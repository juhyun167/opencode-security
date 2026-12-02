// Rules of engagement: policy validation, deterministic decisions, persistence, and upstream proxy handling.
import assert from "node:assert/strict";
import { mkdirSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { getPolicy, listBlocks, recordBlock } from "../src/core/policy-store.ts";
import { MAX_HTTP_BLOCK_TARGETS, PolicyEnforcer } from "../src/policy/enforcer.ts";
import { renderReport } from "../src/core/report.ts";
import { addIntents, createRun, defineRun, setPendingConfirmation, upsertComponents } from "../src/core/store.ts";
import { activeAdvisories, decideHttp, decideNet, diffPolicy, needsInspection, pathReadings, PolicyError, recordWriteRefusal, renderPolicy, ruleLine, sandboxFilesystem, storedPolicy, validatePolicy } from "../src/policy/policy.ts";
import { chooseBwrapPath, DEDICATED_BWRAP_PATH, explainSandboxFailure, resolveUpstream } from "../src/sandbox/runtime.ts";
import { activeRun, approvePolicy, tempDb, tempDir } from "./helpers.ts";

const policy = validatePolicy({
	rules: [
		{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" },
		{ effect: "allow", action: "net.connect", host: "*.staging.example.com", ports: "443,8000-8100" },
		{ effect: "allow", action: "net.connect", cidr: "10.20.0.0/16" },
		{ effect: "deny", action: "net.connect", host: "admin.staging.example.com" },
		{ effect: "deny", action: "net.connect", cidr: "10.20.5.0/24", note: "production segment" },
	],
	advisories: ["Keep request rates low."],
});

test("validatePolicy assigns ids and rejects ambiguous or unenforceable rules", () => {
	assert.deepEqual(
		policy.rules.map((r) => r.id),
		["R1", "R2", "R3", "R4", "R5"],
	);
	const bad: Array<[unknown, RegExp]> = [
		[{ effect: "allow", action: "net.connect", host: "http://x.com" }, /exact name/],
		[{ effect: "allow", action: "net.connect", host: "a.com", cidr: "10.0.0.0/8" }, /exactly one of host or cidr/],
		[{ effect: "allow", action: "net.connect" }, /exactly one of host or cidr/],
		[{ effect: "allow", action: "net.connect", host: "a.com", ports: "0" }, /outside 1-65535/],
		[{ effect: "allow", action: "net.connect", host: "a.com", ports: "90-80" }, /reversed/],
		[{ effect: "allow", action: "net.connect", cidr: "10.0.0.0/33" }, /prefix bits/],
		[{ effect: "deny", action: "fs.read", path: "/etc" }, /file rules are not supported/],
		[{ effect: "allow", action: "fs.write", path: "out" }, /file rules are not supported/],
		[{ effect: "maybe", action: "net.connect", host: "a" }, /effect/],
		[{ effect: "allow", action: "exec", host: "a" }, /action/],
	];
	for (const [rule, re] of bad) assert.throws(() => validatePolicy({ rules: [rule as never] }), (e: Error) => e instanceof PolicyError && re.test(e.message), JSON.stringify(rule));
});

test("decideNet: no policy denies, deny wins over allow, default deny, ports and wildcards", () => {
	assert.equal(decideNet(undefined, { host: "localhost", port: 8080 }).allowed, false);
	assert.deepEqual(decideNet(policy, { host: "localhost", port: 8080 }), { allowed: true, ruleId: "R1", reason: "localhost:8080 is allowed by R1" });
	assert.equal(decideNet(policy, { host: "localhost", port: 8081 }).allowed, false, "other port");
	assert.equal(decideNet(policy, { host: "localhost", port: 8081 }).ruleId, undefined, "default deny has no rule");
	// Loopback names are one host.
	for (const h of ["127.0.0.1", "::1", "[::1]", "LOCALHOST.", "app.localhost"]) assert.equal(decideNet(policy, { host: h, port: 8080 }).allowed, true, h);
	assert.equal(decideNet(policy, { host: "api.staging.example.com", port: 443 }).ruleId, "R2");
	assert.equal(decideNet(policy, { host: "api.staging.example.com", port: 8050 }).ruleId, "R2", "port range");
	assert.equal(decideNet(policy, { host: "staging.example.com", port: 443 }).allowed, false, "*.domain does not cover the apex");
	assert.equal(decideNet(policy, { host: "evil-staging.example.com", port: 443 }).allowed, false);
	const admin = decideNet(policy, { host: "admin.staging.example.com", port: 443 });
	assert.equal(admin.allowed, false);
	assert.equal(admin.ruleId, "R4", "deny wins over the wildcard allow");
	// CIDR: literals directly, names through resolved addresses.
	assert.equal(decideNet(policy, { host: "10.20.1.9", port: 22 }).ruleId, "R3");
	assert.equal(decideNet(policy, { host: "10.20.5.9", port: 80 }).ruleId, "R5");
	assert.equal(decideNet(policy, { host: "db.internal", port: 5432 }, ["10.20.1.4"]).ruleId, "R3", "all addresses in an allowed range");
	assert.equal(decideNet(policy, { host: "db.internal", port: 5432 }, ["10.20.1.4", "192.168.1.1"]).allowed, false, "one address outside the allowed range");
	assert.equal(decideNet(policy, { host: "api.staging.example.com", port: 443 }, ["10.20.5.7"]).ruleId, "R5", "a name resolving into a denied range is denied");
	assert.equal(decideNet(policy, { host: "db.internal", port: 5432 }).allowed, false, "unresolved names never match cidr rules");
});

test("file rules are gone: refused on input, ignored in stored policies; only record files stay protected", () => {
	assert.throws(() => validatePolicy({ rules: [{ effect: "deny", action: "fs.read" as never, path: "secrets" } as never] }), /file rules are not supported/);
	// A policy approved by an earlier version: file rules are dropped and the others keep their ids.
	const old = storedPolicy({
		rules: [
			{ id: "R1", effect: "deny", action: "fs.read", path: "secrets" },
			{ id: "R2", effect: "allow", action: "net.connect", host: "localhost", ports: "8080" },
			{ id: "R3", effect: "allow", action: "fs.write", path: "out" },
			{ id: "R4", effect: "deny", action: "net.connect", host: "localhost", ports: "9090" },
		] as never,
		advisories: ["keep request rates low"],
	});
	assert.deepEqual(old.rules.map((r) => `${r.id} ${r.effect} ${r.action}`), ["R2 allow net.connect", "R4 deny net.connect"]);
	assert.equal(decideNet(old, { host: "127.0.0.1", port: 9090 }).ruleId, "R4");
	assert.deepEqual(old.advisories, ["keep request rates low"]);

	const t = tempDir();
	try {
		mkdirSync(join(t.dir, ".opencode-security"), { recursive: true });
		const db = join(t.dir, ".opencode-security", "security.db");
		const records = [db, `${db}-wal`, `${db}-shm`];
		assert.equal(recordWriteRefusal("src/app.js", t.dir, records), undefined, "ordinary files are not restricted");
		assert.equal(recordWriteRefusal("/etc/hosts", t.dir, records), undefined);
		assert.match(recordWriteRefusal(".opencode-security/security.db", t.dir, records)!, /record file/);
		assert.match(recordWriteRefusal(`${db}-wal`, t.dir, records)!, /record file/);
		symlinkSync(db, join(t.dir, "alias.db"));
		assert.match(recordWriteRefusal("alias.db", t.dir, records)!, /record file/, "a symlink to a record file is resolved");
		const fs = sandboxFilesystem(t.dir, records);
		assert.deepEqual(fs.denyRead, []);
		assert.deepEqual(fs.allowWrite, ["/"]);
		assert.equal(fs.denyWrite.length, 3);
		assert.ok(fs.denyWrite[0]!.endsWith("/.opencode-security/security.db"));
	} finally {
		t.cleanup();
	}
});

test("renderPolicy and diffPolicy describe rules, defaults, and advisories", () => {
	const text = renderPolicy(policy);
	assert.match(text, /R5 deny  net\.connect +10\.20\.5\.0\/24  \(production segment\)/);
	assert.match(text, /Default: deny every connection and request no rule allows\. Local file access is not restricted/);
	assert.doesNotMatch(text, /HTTP inspection/);
	assert.match(text, /NOT enforced/);
	const next = validatePolicy({ rules: [policy.rules[0]!, { effect: "allow", action: "net.connect", host: "localhost", ports: "9090" }] });
	const d = diffPolicy(policy, next);
	assert.ok(d.added.some((l) => l.includes("localhost:9090")));
	assert.equal(d.removed.length, 5, "four rules and the advisory removed");
});

test("define_run requires an approved policy; versions and refusals are stored", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "r" });
		setPendingConfirmation(t.db, run.id, { tool_call_id: "x", questions: [], answers: "Approve", at: new Date().toISOString() });
		const input = { scope: { targets: [{ kind: "repository", locator: t.dir }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] };
		assert.throws(() => defineRun(t.db, run.id, input), /request_policy_approval/);
		assert.equal(approvePolicy(t.db, run.id), 1);
		assert.equal(approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080,9090" }]), 2);
		assert.equal(getPolicy(t.db, run.id)!.version, 2);
		defineRun(t.db, run.id, input);
		const a = recordBlock(t.db, { runId: run.id, intentId: 7, actor: "worker", action: "net.connect", target: "10.0.0.1:22", reason: "default deny" });
		const b = recordBlock(t.db, { runId: run.id, intentId: 7, actor: "worker", action: "net.connect", target: "10.0.0.1:22", reason: "default deny" });
		recordBlock(t.db, { runId: run.id, actor: "planner", action: "net.connect", target: "10.0.0.1:22", reason: "default deny" });
		recordBlock(t.db, { runId: run.id, actor: "planner", action: "net.connect", target: "10.0.0.1:22", reason: "default deny" });
		assert.deepEqual([a.first, b.first, b.count], [true, false, 2]);
		const blocks = listBlocks(t.db, run.id);
		assert.equal(blocks.length, 2, "repeats update one row per actor and target");
		const events = t.db.prepare("SELECT COUNT(*) c FROM run_events WHERE run_id = ? AND kind = 'policy_block'").get(run.id) as { c: number };
		assert.equal(events.c, 2, "only first occurrences reach the event log");
	} finally {
		t.cleanup();
	}
});

test("add_intents rejects web targets the approved policy denies", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" },
			{ effect: "deny", action: "net.connect", host: "prod.example.com" },
		]);
		const up = (kind: string, locator: string) => upsertComponents(t.db, run.id, "worker:1", t.dir, [{ ref: "c", kind, locator }] as never).ids.c!;
		const ok = up("web.endpoint", "GET http://localhost:8080/api/orders");
		const out = up("web.origin", "https://prod.example.com");
		const other = up("web.origin", "http://localhost:9000");
		const mk = (cid: number) => [{ title: `t${cid}`, objective: "o", done_when: "d", method: "behavioral_test" as const, component_ids: [cid] }];
		assert.doesNotThrow(() => addIntents(t.db, run.id, mk(ok)));
		assert.throws(() => addIntents(t.db, run.id, mk(out)), /outside the approved policy.*denied by R2/);
		assert.throws(() => addIntents(t.db, run.id, mk(other)), /default deny/);
	} finally {
		t.cleanup();
	}
});

test("report shows policy versions, enforcement, advisories, and refusals", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }], ["No account lockout."]);
		recordBlock(t.db, { runId: run.id, intentId: 3, actor: "worker", action: "net.connect", target: "example.org:443", reason: "default deny", policyVersion: 2 });
		const md = renderReport(t.db, run.id, { runDir: t.dir });
		assert.match(md, /### Rules of engagement/);
		assert.match(md, /Policy version 2/);
		assert.match(md, /No account lockout/);
		assert.match(md, /\| intent #1 \| net.connect \| `example.org:443` \| default \(v2\) \| 1 \|/);
	} finally {
		t.cleanup();
	}
});

test("resolveUpstream chains through HTTP(S) proxies and reports SOCKS-only setups", () => {
	assert.deepEqual(resolveUpstream({}), {});
	const env = { HTTPS_PROXY: "http://u:secret@proxy.corp:3128", NO_PROXY: "localhost,10.0.0.0/8" };
	const r = resolveUpstream(env);
	assert.deepEqual(r.upstream, { https: "http://u:secret@proxy.corp:3128", noProxy: "localhost,10.0.0.0/8" });
	assert.ok(r.description && !r.description.includes("secret"), "credentials are not shown");
	assert.deepEqual(resolveUpstream({ ALL_PROXY: "http://proxy.corp:8080" }).upstream, { http: "http://proxy.corp:8080", https: "http://proxy.corp:8080" });
	assert.match(resolveUpstream({ ALL_PROXY: "socks5://proxy.corp:1080" }).problem ?? "", /Upstream proxy not supported: ALL_PROXY=socks5/);
	assert.match(resolveUpstream({ HTTPS_PROXY: "socks5h://u:p@proxy:1080" }).problem ?? "", /HTTPS_PROXY=socks5h:\/\/\*\*\*@proxy:1080/);
	assert.equal(resolveUpstream({ ALL_PROXY: "socks5://x:1" }, { https: "http://ok:3128" }).problem, undefined, "the setting overrides the environment");
});

test("Linux sandbox helpers: bubblewrap choice and readable AppArmor failures", () => {
	assert.equal(chooseBwrapPath(undefined, "darwin", () => true), undefined);
	assert.equal(chooseBwrapPath("/opt/bwrap", "linux", () => false), "/opt/bwrap");
	assert.equal(chooseBwrapPath(undefined, "linux", (p) => p === DEDICATED_BWRAP_PATH), DEDICATED_BWRAP_PATH);
	assert.equal(chooseBwrapPath(undefined, "linux", () => false), undefined);
	const raw = "apply-seccomp: write /proc/self/setgroups (nested userns is capability-restricted; caller must provide CAP_SYS_ADMIN): Permission denied";
	assert.match(explainSandboxFailure(raw), /^the OS blocks the user namespaces the Linux sandbox needs \(Ubuntu 24\.04\+ AppArmor/);
	assert.equal(explainSandboxFailure("something else"), "something else");
});

// ── HTTP method and path rules (docs/DESIGN.md §16) ─────────────

test("http.request rules: validation and rendering", () => {
	const p = validatePolicy({
		rules: [
			{ effect: "allow", action: "http.request", host: "A.com", methods: ["get", "HEAD"], paths: ["/b/**"] },
			{ effect: "deny", action: "http.request", host: "a.com", ports: "443", paths: ["/users/*/orders", "/admin/"] },
			{ effect: "deny", action: "http.request", host: "a.com", methods: ["DELETE"], paths: ["/**"] },
		],
	});
	assert.deepEqual(p.rules[0], { id: "R1", effect: "allow", action: "http.request", host: "a.com", methods: ["GET", "HEAD"], paths: ["/b/**"] });
	assert.deepEqual(p.rules[1]!.paths, ["/users/*/orders", "/admin"]);
	assert.equal(p.rules[2]!.paths, undefined, '"/**" is every path');
	assert.equal(ruleLine(p.rules[0]!), "R1 allow http.request GET,HEAD a.com /b/**");
	assert.equal(ruleLine(p.rules[1]!), "R2 deny  http.request * a.com:443 /users/*/orders /admin");
	assert.equal(needsInspection(p), true);
	assert.match(renderPolicy(p), /HTTP inspection is ON for this run/);
	const bad: Array<[unknown, RegExp]> = [
		[{ effect: "allow", action: "http.request", host: "a.com" }, /give methods, paths, or both/],
		[{ effect: "allow", action: "http.request", host: "a.com", methods: ["*"] }, /give methods, paths, or both/],
		[{ effect: "allow", action: "http.request", paths: ["/b"] }, /exactly one of host or cidr/],
		[{ effect: "allow", action: "http.request", host: "a.com", paths: ["b"] }, /must start with/],
		[{ effect: "allow", action: "http.request", host: "a.com", paths: ["/b?x=1"] }, /plain path pattern/],
		[{ effect: "allow", action: "http.request", host: "a.com", paths: ["/a/../b"] }, /dot segments/],
		[{ effect: "allow", action: "http.request", host: "a.com", paths: ["/a/**/b"] }, /last segment/],
		[{ effect: "allow", action: "http.request", host: "a.com", paths: ["/a/b*"] }, /partial wildcards/],
		[{ effect: "allow", action: "http.request", host: "a.com", methods: ["GE T"] }, /not an HTTP method/],
		[{ effect: "allow", action: "net.connect", host: "a.com", paths: ["/b"] }, /only for http.request/],
	];
	for (const [rule, re] of bad) assert.throws(() => validatePolicy({ rules: [rule as never] }), (e: Error) => e instanceof PolicyError && re.test(e.message), JSON.stringify(rule));
});

test('decideHttp: "only a.com/b" and "a.com except /b"', () => {
	const get = (policy: ReturnType<typeof validatePolicy>, target: string, method = "GET", host = "a.com") => decideHttp(policy, { host, port: 443, method, target });
	// "Access only a.com/b/*": one allow http.request rule.
	const only = validatePolicy({ rules: [{ effect: "allow", action: "http.request", host: "a.com", paths: ["/b/**"] }] });
	assert.deepEqual(decideNet(only, { host: "a.com", port: 443 }).httpRuled, true);
	assert.equal(decideNet(only, { host: "a.com", port: 443 }).allowed, true, "the connection may carry allowed requests");
	assert.equal(decideNet(only, { host: "other.com", port: 443 }).allowed, false);
	assert.equal(get(only, "/b/items/1").ruleId, "R1");
	assert.equal(get(only, "/b").allowed, true);
	assert.equal(get(only, "/b/items", "POST").allowed, true, "no method condition");
	assert.equal(get(only, "/c").allowed, false);
	assert.match(get(only, "/c").reason, /GET a\.com:443\/c is not covered by any allow rule/);
	assert.equal(get(only, "/b/../c").allowed, false, "may be read as /c");
	assert.equal(get(only, "/b/x/../y").allowed, true, "stays under /b in every reading");
	assert.equal(get(only, "/b/..%2f..%2fetc/passwd").allowed, false);
	assert.equal(get(only, "/b/download?file=../../etc/passwd").allowed, true, "query strings are not judged");
	assert.equal(get(only, "/B/items").allowed, false, "allow rules compare case-sensitively");
	assert.equal(get(only, "/b/x", "GET", "other.com").allowed, false);

	// "Access only a.com, but not /b/": allow net.connect plus deny http.request.
	const except = validatePolicy({
		rules: [
			{ effect: "allow", action: "net.connect", host: "a.com" },
			{ effect: "deny", action: "http.request", host: "a.com", paths: ["/b/**"] },
		],
	});
	assert.equal(decideNet(except, { host: "a.com", port: 443 }).httpRuled, true);
	assert.equal(get(except, "/c").ruleId, "R1");
	assert.equal(get(except, "/c?next=/b/x").allowed, true);
	assert.equal(get(except, "/files/..%2f..%2fetc/passwd").allowed, true, "manipulated paths that never read as /b pass");
	for (const target of ["/b", "/b/items", "/%62/items", "/B/items", "/c/../b/items", "/c/..;/b/x", "//b/x", "/c\\..\\b", "/%2562/x", "/b;v=1/x", "/c/%2e%2e/b", "/x/%zz"])
		assert.equal(get(except, target).ruleId, "R2", `${target} is refused`);
	assert.match(get(except, "/b/items").reason, /denied by R2 \(deny \* a\.com \/b\/\*\*\)/);
	assert.equal(get(except, "/b", "GET", "other.com").allowed, false);
	assert.equal(decideNet(except, { host: "other.com", port: 443 }).httpRuled, undefined);
});

test("decideHttp: methods, override headers, Host header, deny net.connect, switched-off rules", () => {
	const p = validatePolicy({
		rules: [
			{ effect: "allow", action: "http.request", host: "api.test", methods: ["GET", "HEAD"] },
			{ effect: "allow", action: "http.request", host: "api.test", methods: ["POST"], paths: ["/v1/orders/**"] },
			{ effect: "allow", action: "net.connect", host: "shop.test" },
			{ effect: "deny", action: "http.request", host: "shop.test", methods: ["DELETE", "PUT"] },
			{ effect: "deny", action: "net.connect", host: "prod.test" },
			{ effect: "allow", action: "net.connect", host: "*" , ports: "8443" },
		],
	});
	const d = (host: string, method: string, target: string, extra: Record<string, unknown> = {}) => decideHttp(p, { host, port: 443, method, target, ...extra });
	assert.equal(d("api.test", "GET", "/anything").ruleId, "R1");
	assert.equal(d("api.test", "POST", "/v1/orders/7").ruleId, "R2");
	assert.equal(d("api.test", "POST", "/v1/users").allowed, false);
	assert.equal(d("api.test", "GET", "/x", { overrideMethods: ["DELETE"] }).allowed, false, "an override header must be allowed too");
	assert.equal(d("shop.test", "POST", "/cart").ruleId, "R3");
	assert.equal(d("shop.test", "DELETE", "/cart/1").ruleId, "R4");
	assert.equal(d("shop.test", "POST", "/cart/1", { overrideMethods: ["DELETE"] }).ruleId, "R4", "deny matches the override header");
	assert.equal(d("shop.test", "GET", "/", { headerHost: "prod.test" }).ruleId, "R5", "deny rules also apply to the Host header");
	assert.equal(d("shop.test", "GET", "/", { headerHost: "elsewhere.test" }).allowed, true, "a Host header alone does not refuse");
	assert.equal(d("prod.test", "GET", "/").ruleId, "R5");
	assert.equal(decideHttp(undefined, { host: "a", method: "GET", target: "/" }).allowed, false);

	const off = storedPolicy({ rules: p.rules.map((r) => (r.id === "R4" ? { ...r, disabled: true } : r)), advisories: ["slow", "no lockout"], advisories_off: ["slow", "unknown"] });
	assert.equal(off.rules[3]!.disabled, true);
	assert.equal(decideHttp(off, { host: "shop.test", port: 443, method: "DELETE", target: "/cart/1" }).ruleId, "R3", "a switched-off deny no longer applies");
	assert.equal(decideNet(off, { host: "shop.test", port: 443 }).httpRuled, undefined);
	assert.deepEqual(off.advisories_off, ["slow"]);
	assert.deepEqual(activeAdvisories(off), ["no lockout"]);
	assert.match(renderPolicy(off), /R4 deny  http\.request DELETE,PUT shop\.test  \[OFF\]/);
	const onlyOff = storedPolicy({ rules: [{ effect: "deny", action: "http.request", host: "x.test", methods: ["PUT"], disabled: true }] });
	assert.equal(needsInspection(onlyOff), false, "switched-off HTTP rules do not turn inspection on");
	assert.ok(diffPolicy(p, off).added.some((l) => l.includes("[OFF]")));
});

test("pathReadings covers the ways servers read a path", () => {
	assert.deepEqual(pathReadings("/a/b?x=1").readings, ["/a/b"]);
	assert.deepEqual(new Set(pathReadings("/public/../admin").readings), new Set(["/admin", "/public/../admin"]));
	assert.deepEqual(new Set(pathReadings("/%61dmin").readings), new Set(["/%61dmin", "/admin"]));
	assert.ok(pathReadings("/a%252f..%252fadmin").readings.includes("/admin"));
	assert.equal(pathReadings("/a/%zz").unreadable, true);
	assert.equal(pathReadings("/a/%00").unreadable, true);
	assert.equal(pathReadings("/%2525252561").unreadable, true, "encoding nested too deep");
});

test("enforcer: HTTP-ruled destinations need inspection; request refusals are recorded with a cap", async () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "a.com" },
			{ effect: "deny", action: "http.request", host: "a.com", paths: ["/b/**"] },
			{ effect: "allow", action: "net.connect", host: "plain.test" },
		]);
		let inspecting = false;
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, cwd: t.dir, protectedPaths: [], inspecting: () => inspecting });
		assert.equal(enforcer.wantsInspection(), true);
		const before = await enforcer.judge("a.com", 443);
		assert.equal(before.allowed, false);
		assert.match(before.reason, /need request inspection/);
		assert.equal((await enforcer.judge("plain.test", 443)).allowed, true, "destinations without HTTP rules are unaffected");
		inspecting = true;
		assert.equal((await enforcer.judge("a.com", 443)).allowed, true);
		assert.equal((await enforcer.judgeRequest({ host: "a.com", port: 443, method: "GET", target: "/c" })).allowed, true);
		const refused = await enforcer.judgeRequest({ host: "a.com", port: 443, method: "GET", target: "/b/secret?token=1" });
		assert.equal(refused.allowed, false);
		const rows = listBlocks(t.db, run.id).filter((b) => b.action === "http.request");
		assert.deepEqual(rows.map((b) => [b.target, b.rule_id]), [["GET a.com:443/b/secret", "R2"]], "the query string is not recorded");
		for (let i = 0; i < MAX_HTTP_BLOCK_TARGETS + 20; i++) await enforcer.judgeRequest({ host: "a.com", port: 443, method: "GET", target: `/b/fuzz-${i}` });
		const after = listBlocks(t.db, run.id, { limit: 1000 }).filter((b) => b.action === "http.request");
		assert.equal(after.length, MAX_HTTP_BLOCK_TARGETS + 1, "past the cap, further paths share one row");
		const rest = after.find((b) => b.target === "GET a.com:443 (other paths)")!;
		assert.equal(rest.count, 21);
	} finally {
		t.cleanup();
	}
});

test("add_intents decides endpoint components as requests", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "r" });
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "a.com" },
			{ effect: "deny", action: "http.request", host: "a.com", paths: ["/b/**"] },
			{ effect: "deny", action: "http.request", host: "a.com", methods: ["DELETE"] },
		]);
		setPendingConfirmation(t.db, run.id, { tool_call_id: "x", questions: [], answers: "Approve", at: new Date().toISOString() });
		defineRun(t.db, run.id, { scope: { targets: [{ kind: "api", locator: "https://a.com" }], modes: ["behavioral_test"] }, goals: [{ text: "g", success_criteria: "c" }] });
		const up = (locator: string) => upsertComponents(t.db, run.id, "worker:1", t.dir, [{ ref: "c", kind: "web.endpoint", locator }] as never).ids.c!;
		const ids = [up("GET https://a.com/c/{id}"), up("GET https://a.com/b/items/{id}"), up("DELETE https://a.com/c/{id}")];
		const intent = (cid: number) => addIntents(t.db, run.id, [{ title: `t${cid}`, objective: "o", done_when: "d", method: "behavioral_test", component_ids: [cid] }]);
		assert.equal(intent(ids[0]!).ids.length, 1);
		assert.throws(() => intent(ids[1]!), /GET https:\/\/a\.com(:443)?\/b\/items\/\{id\}\) is outside the approved policy.*denied by R2/);
		assert.throws(() => intent(ids[2]!), /denied by R3/);
	} finally {
		t.cleanup();
	}
});

test("enforcer: an observed process passes where only the default denies; deny rules hold and nothing is recorded", async () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		let inspecting = false;
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "planner", intentId, cwd: t.dir, protectedPaths: [], inspecting: () => inspecting });
		const observe = { observe: true };
		const noPolicy = new PolicyEnforcer({ db: () => t.db, runId: () => 987654, actor: "planner", intentId, cwd: t.dir, protectedPaths: [] });
		assert.equal((await noPolicy.judge("idp.test", 443, observe)).allowed, false, "no policy yet: nothing passes");
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "app.test" },
			{ effect: "deny", action: "net.connect", host: "internal.test" },
			{ effect: "deny", action: "net.connect", cidr: "10.0.0.0/8" },
		]);
		const blocks = () => (t.db.prepare("SELECT COUNT(*) c FROM policy_blocks").get() as { c: number }).c;
		const base = blocks();
		assert.deepEqual(await enforcer.judge("idp.test", 443, observe), { allowed: true, observed: true, reason: "idp.test:443 is not covered by any rule; let through and recorded for the user's login" });
		assert.equal((await enforcer.judge("app.test", 443, observe)).observed, undefined, "allowed by a rule: not an observation");
		assert.equal(blocks(), base, "observed passes are not refusals");
		assert.equal((await enforcer.judge("internal.test", 443, observe)).allowed, false, "a deny rule still refuses");
		assert.equal((await enforcer.judge("10.1.2.3", 80, observe)).allowed, false, "a deny range still refuses");
		assert.equal((await enforcer.judge("idp.test", 443)).allowed, false, "everyone else is refused as before");
		assert.equal(blocks(), base + 3);

		// With HTTP rules: deny rules are applied request by request, so the connection passes only under inspection.
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "app.test" },
			{ effect: "allow", action: "http.request", host: "app.test", methods: ["GET"] },
			{ effect: "deny", action: "http.request", host: "*", paths: ["/admin/**"] },
		]);
		assert.equal((await enforcer.judge("idp.test", 443, observe)).allowed, false, "without inspection the deny rule for every host could not be applied");
		inspecting = true;
		assert.equal((await enforcer.judge("idp.test", 443, observe)).observed, true);
		assert.equal((await enforcer.judgeRequest({ host: "idp.test", port: 443, method: "POST", target: "/authorize" }, observe)).observed, true);
		assert.equal((await enforcer.judgeRequest({ host: "idp.test", port: 443, method: "GET", target: "/admin/x" }, observe)).allowed, false, "the deny rule holds for the observed window");
		assert.equal((await enforcer.judgeRequest({ host: "idp.test", port: 443, method: "POST", target: "/authorize" })).allowed, false);
	} finally {
		t.cleanup();
	}
});
