// Real sandbox (srt) end to end, through the same pieces the planner and workers use: PolicyEnforcer
// as judge, the sandboxed bash operations, and the review DB. Skipped where the sandbox cannot run.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { connect as netConnect } from "node:net";
import type { Duplex } from "node:stream";
import { createSecureContext, TLSSocket } from "node:tls";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { localRunner } from "../src/sandbox/local.ts";
import { recordFiles } from "../src/core/paths.ts";
import { getPolicy, listBlocks, savePolicy } from "../src/core/policy-store.ts";
import { PolicyEnforcer } from "../src/policy/enforcer.ts";
import { refusalNote } from "../src/sandbox/bash.ts";
import { chooseBwrapPath, createSandbox, upstreamInspectionPatched } from "../src/sandbox/runtime.ts";
import { activeRun, approvePolicy, tempDb } from "./helpers.ts";

const hasCurl = (() => {
	try {
		execFileSync("curl", ["--version"], { stdio: "ignore" });
		return true;
	} catch {
		return false;
	}
})();
const has = (cmd: string, args: string[]) => {
	try {
		execFileSync(cmd, args, { stdio: "ignore" });
		return true;
	} catch {
		return false;
	}
};
const supported =
	hasCurl &&
	((process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec")) ||
		(process.platform === "linux" && has("bwrap", ["--version"]) && has("socat", ["-V"]) && has("rg", ["--version"])));

function serve(body: string): Promise<{ server: Server; port: number }> {
	return new Promise((resolve) => {
		const server = createServer((_q, r) => r.end(body));
		server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port }));
	});
}

test("sandbox enforces the approved policy on real commands", { skip: supported ? false : "needs curl and macOS sandbox-exec, or Linux bubblewrap, socat and ripgrep" }, async () => {
	const t = tempDb();
	const inScope = await serve("in-scope");
	const outOfScope = await serve("out-of-scope");
	const sandbox = createSandbox();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "localhost", ports: String(inScope.port) }]);
		const artifact = join(t.dir, "artifacts", String(intentId));
		mkdirSync(artifact, { recursive: true });
		const enforcer = new PolicyEnforcer({
			db: () => t.db,
			runId: () => run.id,
			actor: "worker",
			intentId,
			cwd: t.dir,
			protectedPaths: recordFiles(t.path),
		});
		const bwrapPath = chooseBwrapPath(undefined);
		await sandbox.start(enforcer.judge, undefined, bwrapPath ? { bwrapPath } : {});
		assert.equal(await sandbox.selfTest(), undefined, "self-test passes");

		const local = { exec: localRunner() };
		const run1 = async (command: string) => {
			let out = "";
			const r = await sandbox.exec(command, t.dir, enforcer.sandboxFs(), { onData: (d) => (out += d.toString()) }, (c, d, o) => local.exec(c, d, o));
			return { out, ...r };
		};
		const allowed = await run1(`curl -sS -m 5 http://127.0.0.1:${inScope.port}/`);
		assert.equal(allowed.out.trim(), "in-scope");
		const denied = await run1(`curl -sS -m 5 http://127.0.0.1:${outOfScope.port}/`);
		assert.doesNotMatch(denied.out, /out-of-scope/);
		assert.equal(denied.refused.length, 1);
		assert.match(refusalNote(denied.refused), /opencode-security policy: 127\.0\.0\.1:\d+ is not covered by any allow rule/);
		const bypass = await run1(`curl -sS -m 5 --noproxy '*' http://127.0.0.1:${outOfScope.port}/`);
		assert.doesNotMatch(bypass.out, /out-of-scope/, "direct connections are blocked by the OS sandbox");
		// Files are not restricted, except the review's record files. Temp files work (TMPDIR exists).
		const before = readFileSync(t.path);
		const write = await run1(
			`echo ok > ${join(artifact, "w.txt")} && echo wrote; echo ok > ${join(t.dir, "other-file.txt")} && echo wrote-elsewhere; f=$(mktemp) && echo tmp-ok && rm -f "$f"; (echo x >> ${t.path}) 2>&1 || echo db-refused; (rm -f ${t.path}) 2>&1 || echo db-rm-refused`,
		);
		assert.match(write.out, /wrote\n/);
		assert.match(write.out, /wrote-elsewhere/);
		assert.match(write.out, /tmp-ok/);
		assert.match(write.out, /db-refused/);
		assert.match(write.out, /db-rm-refused/);
		assert.equal(readFileSync(join(artifact, "w.txt"), "utf8").trim(), "ok");
		assert.equal(readFileSync(join(t.dir, "other-file.txt"), "utf8").trim(), "ok");
		assert.ok(readFileSync(t.path).equals(before), "the review database is unchanged");

		const blocks = listBlocks(t.db, run.id);
		assert.ok(blocks.some((b) => b.actor === "worker" && b.intent_id === intentId && b.target === `127.0.0.1:${outOfScope.port}`));
		assert.ok(!blocks.some((b) => b.target.endsWith(`:${inScope.port}`)));

		// A new policy version applies to the next connection without restarting the sandbox.
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: `${inScope.port},${outOfScope.port}` }]);
		const now = await run1(`curl -sS -m 5 http://127.0.0.1:${outOfScope.port}/`);
		assert.equal(now.out.trim(), "out-of-scope");
	} finally {
		await sandbox.stop();
		inScope.server.close();
		outOfScope.server.close();
		t.cleanup();
	}
});

// ── HTTP inspection mode (docs/DESIGN.md §16) ───────────────────

const skipReason = "needs curl and macOS sandbox-exec, or Linux bubblewrap, socat and ripgrep";

function recordingServer(): Promise<{ server: Server; port: number; hits: string[] }> {
	return new Promise((resolve) => {
		const hits: string[] = [];
		const server = createServer((q, r) => {
			hits.push(`${q.method} ${q.url}`);
			r.end("target-ok");
		});
		server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port, hits }));
	});
}

test("inspection mode enforces method and path rules on real commands and switches back", { skip: supported ? false : skipReason }, async () => {
	const t = tempDb();
	const target = await recordingServer();
	const sandbox = createSandbox();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const port = String(target.port);
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "localhost", ports: port },
			{ effect: "deny", action: "http.request", host: "localhost", ports: port, paths: ["/admin/**"] },
			{ effect: "deny", action: "http.request", host: "localhost", ports: port, methods: ["DELETE"] },
		]);
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, cwd: t.dir, protectedPaths: recordFiles(t.path), inspecting: () => sandbox.inspecting() });
		const bwrapPath = chooseBwrapPath(undefined);
		await sandbox.start(enforcer.judge, undefined, { ...(bwrapPath ? { bwrapPath } : {}), requestJudge: enforcer.judgeRequest });
		assert.equal(sandbox.inspecting(), false);
		const local = { exec: localRunner() };
		const run1 = async (command: string) => {
			let out = "";
			const r = await sandbox.exec(command, t.dir, enforcer.sandboxFs(), { onData: (d) => (out += d.toString()) }, (c, d, o) => local.exec(c, d, o), enforcer.wantsInspection());
			return { out, ...r };
		};
		const C = "curl -sS -m 8 -w ' <%{http_code}>'";
		const base = `http://127.0.0.1:${port}`;

		const ok = await run1(`${C} ${base}/api/items`);
		assert.equal(sandbox.inspecting(), true, "the first command switched the proxy to inspection (its self-test passed)");
		assert.match(ok.out, /target-ok <200>/);

		const admin = await run1(`${C} ${base}/admin/users`);
		assert.match(admin.out, /\[opencode-security policy\] GET 127\.0\.0\.1:\d+\/admin\/users is denied by R2/);
		assert.match(admin.out, /not the target's response/);
		assert.match(admin.out, /<403>/);
		assert.equal(admin.refused.length, 1);
		assert.match(refusalNote(admin.refused), /deny http-request GET http:\/\/127\.0\.0\.1:\d+\/admin\/users/);

		// Spellings a server may read as /admin are refused; other manipulated paths reach the target as spelled.
		const tricks = await run1(
			[`${C} --path-as-is '${base}/public/../admin/a'`, `${C} '${base}/%61dmin/b'`, `${C} '${base}/ADMIN/c'`, `${C} '${base}/x;y/..;/admin/d'`, `${C} --path-as-is '${base}/files/..%2f..%2fetc/passwd'`].join("; echo; "),
		);
		assert.equal((tricks.out.match(/<403>/g) ?? []).length, 4, tricks.out);
		assert.equal((tricks.out.match(/target-ok <200>/g) ?? []).length, 1);

		const del = await run1(`${C} -X DELETE ${base}/api/items/1; echo; ${C} -X POST -H 'X-HTTP-Method-Override: DELETE' ${base}/api/items/1; echo; ${C} -X POST ${base}/api/items`);
		assert.equal((del.out.match(/<403>/g) ?? []).length, 2);
		assert.match(del.out, /is denied by R3/);

		// Tunnels the proxy cannot read are refused, so they cannot carry a refused request.
		const tunnel = await run1(
			`printf 'DELETE /admin/tunnel HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n' | curl -sS -m 5 --proxytunnel -x "$HTTP_PROXY" telnet://127.0.0.1:${port} 2>&1 | head -3; curl -sS -m 5 -X DELETE --socks5-hostname "\${ALL_PROXY#*://}" --noproxy '' ${base}/admin/socks 2>&1 | tail -1`,
		);
		assert.doesNotMatch(tunnel.out, /target-ok/);
		assert.ok(tunnel.refused.length >= 1);

		// Commands in parallel share the proxy.
		const many = await Promise.all([run1(`${C} ${base}/p1`), run1(`${C} ${base}/p2`), run1(`${C} ${base}/admin/p3`)]);
		assert.deepEqual(many.map((m) => /<200>/.test(m.out)), [true, true, false]);

		assert.deepEqual([...target.hits].sort(), ["GET /api/items", "GET /files/..%2f..%2fetc/passwd", "GET /p1", "GET /p2", "POST /api/items"].sort(), "only allowed requests reached the target, spelled as sent");
		const blocks = listBlocks(t.db, run.id).filter((b) => b.action === "http.request");
		assert.ok(blocks.some((b) => b.target === `GET 127.0.0.1:${port}/admin/users` && b.rule_id === "R2" && b.intent_id === intentId));
		assert.ok(blocks.some((b) => b.rule_id === "R3"));

		// The user switches the HTTP rules off: the next command runs in normal mode again.
		const pv = getPolicy(t.db, run.id)!;
		savePolicy(t.db, run.id, { ...pv.policy, rules: pv.policy.rules.map((r) => (r.action === "http.request" ? { ...r, disabled: true } : r)) }, "switched off", { method: "panel", at: new Date().toISOString(), digest: "t" });
		const after = await run1(`${C} -X DELETE ${base}/admin/users`);
		assert.equal(sandbox.inspecting(), false);
		assert.match(after.out, /target-ok <200>/);
	} finally {
		await sandbox.stop();
		target.server.close();
		t.cleanup();
	}
});

const hasOpenssl = has("openssl", ["version"]);

/**
 * An HTTPS review target that only an organization proxy can reach, in the proxy setups found in
 * practice:
 *   proxyTls    the proxy itself is reached over TLS (HTTPS_PROXY=https://...)
 *   inspecting  the proxy decrypts TLS and re-signs every site with the organization CA
 * The process that runs the sandbox trusts the organization CA only (setting targetCaCerts).
 */
async function organizationProxyCase(opts: { proxyTls: boolean; inspecting: boolean }): Promise<void> {
	const t = tempDb();
	const sandbox = createSandbox();
	const closers: Array<() => void> = [];
	const NAME = "external.corp-only.test";
	try {
		const sh = (args: string[]) => execFileSync("openssl", args, { cwd: t.dir, stdio: "ignore" });
		const ca = (name: string, cn: string) => sh(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", `${name}.key`, "-out", `${name}.pem`, "-days", "2", "-subj", `/CN=${cn}`]);
		const leaf = (name: string, issuer: string, san: string) => {
			sh(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${name}`]);
			writeFileSync(join(t.dir, `${name}.cnf`), `subjectAltName=${san}\n`);
			sh(["x509", "-req", "-in", `${name}.csr`, "-CA", `${issuer}.pem`, "-CAkey", `${issuer}.key`, "-CAcreateserial", "-out", `${name}.pem`, "-days", "2", "-extfile", `${name}.cnf`]);
		};
		const pem = (name: string) => readFileSync(join(t.dir, name));
		// Each case gets its own CA names: this process ends up trusting all of them, and two trusted
		// CAs with the same name but different keys make certificate verification pick the wrong one.
		const tag = `${opts.proxyTls ? "https" : "http"}-${opts.inspecting ? "inspecting" : "tunnelling"}-${Date.now()}`;
		ca("org", `ocsec test org CA ${tag}`);
		// With an inspecting proxy the target's own certificate comes from a CA only the proxy trusts.
		if (opts.inspecting) ca("public", `opencode-security test public CA ${tag}`);
		leaf("target", opts.inspecting ? "public" : "org", `DNS:${NAME}`);
		if (opts.inspecting) leaf("resigned", "org", `DNS:${NAME}`);
		if (opts.proxyTls) leaf("proxy", "org", "DNS:localhost,IP:127.0.0.1");

		const targetHits: string[] = [];
		const target = createHttpsServer({ key: pem("target.key"), cert: pem("target.pem") }, (q, r) => {
			targetHits.push(`${q.method} ${q.url}`);
			r.end("external-ok");
		});
		const listenOn = (server: { listen: Function; address: Function }) => new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as { port: number }).port)));
		const targetPort = await listenOn(target);
		closers.push(() => target.close());

		const proxyLog: string[] = [];
		const proxyErrors: string[] = [];
		const decrypted: string[] = [];
		// What an inspecting proxy does with a tunnel: terminate TLS with its own certificate for the
		// site, read the request, and send it on over a new TLS connection that it verifies itself.
		const reader = createServer((q, r) => {
			decrypted.push(`${q.method} ${q.url}`);
			const up = httpsRequest({ host: "127.0.0.1", port: targetPort, servername: NAME, ca: pem("public.pem"), path: q.url, method: q.method, headers: q.headers }, (ur) => {
				r.writeHead(ur.statusCode ?? 502, ur.headers);
				ur.pipe(r);
			});
			up.on("error", (e: Error) => {
				proxyErrors.push(`to target: ${e.message}`);
				r.writeHead(502).end();
			});
			q.pipe(up);
		});
		const onConnect = (q: { url?: string; headers: Record<string, unknown> }, sock: Duplex) => {
			const authed = q.headers["proxy-authorization"] === `Basic ${Buffer.from("corp:secret").toString("base64")}`;
			proxyLog.push(`CONNECT ${q.url}${authed ? "" : " (unauthenticated)"}`);
			if (!authed || q.url !== `${NAME}:443`) return void sock.end("HTTP/1.1 403 Forbidden\r\n\r\n");
			sock.write("HTTP/1.1 200 OK\r\n\r\n");
			sock.on("error", () => {});
			if (opts.inspecting) {
				const secure = new TLSSocket(sock as never, { isServer: true, secureContext: createSecureContext({ key: pem("resigned.key"), cert: pem("resigned.pem") }) });
				secure.on("error", (e: Error) => proxyErrors.push(`resigned TLS: ${e.message}`));
				reader.emit("connection", secure);
				return;
			}
			const up = netConnect(targetPort, "127.0.0.1", () => {
				up.pipe(sock);
				sock.pipe(up);
			});
			up.on("error", () => sock.destroy());
		};
		const refuseDirect = (_q: unknown, r: { writeHead: Function }) => (r.writeHead(502) as { end: Function }).end();
		const proxy = opts.proxyTls ? createHttpsServer({ key: pem("proxy.key"), cert: pem("proxy.pem") }, refuseDirect as never) : createServer(refuseDirect as never);
		proxy.on("connect", onConnect as never);
		proxy.on("tlsClientError", (e: Error) => proxyErrors.push(`tls: ${e.message}`));
		reader.on("clientError", (e: Error) => proxyErrors.push(`reader: ${e.message}`));
		const proxyPort = await listenOn(proxy);
		closers.push(() => proxy.close());

		const { run, intentId } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: NAME, ports: "443" }]);
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, cwd: t.dir, protectedPaths: recordFiles(t.path), inspecting: () => sandbox.inspecting() });
		const bwrapPath = chooseBwrapPath(undefined);
		const proxyUrl = `${opts.proxyTls ? "https" : "http"}://corp:secret@localhost:${proxyPort}`;
		await sandbox.start(
			enforcer.judge,
			{ http: proxyUrl, https: proxyUrl, noProxy: "127.0.0.1" },
			{ ...(bwrapPath ? { bwrapPath } : {}), requestJudge: enforcer.judgeRequest, targetCaCerts: [join(t.dir, "org.pem")] },
		);
		const local = { exec: localRunner() };
		let out = "";
		const C = "curl -sS -m 10 -w ' <%{http_code}>'";

		// Normal mode first (no HTTP rules): the command does its own TLS through the proxy chain. Its
		// client must trust the organization CA itself, as a machine set up for that organization does.
		let plain = "";
		await sandbox.exec(`${C} --cacert ${join(t.dir, "org.pem")} https://${NAME}/normal; echo; ${C} https://${NAME}/untrusted 2>&1 | tail -1`, t.dir, enforcer.sandboxFs(), { onData: (d) => (plain += d.toString()) }, (c, d, o) => local.exec(c, d, o), enforcer.wantsInspection());
		assert.equal(sandbox.inspecting(), false);
		assert.match(plain, /external-ok <200>/, `${plain}\nproxy errors: ${JSON.stringify(proxyErrors)}`);
		assert.match(plain, /<000>/, "without the organization CA the client rejects the certificate it is shown");
		assert.deepEqual(targetHits.splice(0), ["GET /normal"]);
		decrypted.length = 0;

		approvePolicy(t.db, run.id, [{ effect: "allow", action: "http.request", host: NAME, methods: ["GET"], paths: ["/api/**"] }]);
		const r = await sandbox.exec(
			`${C} https://${NAME}/api/items; echo; ${C} https://${NAME}/api/a https://${NAME}/api/b; echo; ${C} -X DELETE https://${NAME}/api/items/1; echo; ${C} https://${NAME}/other`,
			t.dir,
			enforcer.sandboxFs(),
			{ onData: (d) => (out += d.toString()) },
			(c, d, o) => local.exec(c, d, o),
			enforcer.wantsInspection(),
		);
		assert.equal((out.match(/external-ok <200>/g) ?? []).length, 3, `${out}\nproxy log: ${JSON.stringify(proxyLog)}\nread by the proxy: ${JSON.stringify(decrypted)}\nproxy errors: ${JSON.stringify(proxyErrors)}`);
		assert.equal((out.match(/<403>/g) ?? []).length, 2, out);
		assert.equal(r.refused.length, 2);
		assert.deepEqual(targetHits, ["GET /api/items", "GET /api/a", "GET /api/b"], "refused requests never left the machine");
		assert.deepEqual([...new Set(proxyLog)], [`CONNECT ${NAME}:443`], "allowed requests went through the organization proxy, authenticated");
		if (opts.inspecting) assert.deepEqual(decrypted, targetHits, "the inspecting proxy read exactly the allowed requests");
	} finally {
		await sandbox.stop();
		for (const close of closers) close();
		t.cleanup();
	}
}

const proxySkip = !supported ? skipReason : !hasOpenssl ? "needs openssl" : !upstreamInspectionPatched() ? "the sandbox runtime patch is not applied (npm run patch-srt)" : false;
for (const proxyTls of [false, true])
	for (const inspecting of [false, true])
		test(
			`HTTPS through an organization proxy, normal and inspection mode: ${proxyTls ? "HTTPS" : "HTTP"} proxy, ${inspecting ? "TLS-inspecting" : "tunnelling"}`,
			{ skip: proxySkip },
			() => organizationProxyCase({ proxyTls, inspecting }),
		);

test("the sandbox runtime patch script reports its state", () => {
	const script = join(dirname(fileURLToPath(import.meta.url)), "..", "scripts", "patch-srt.mjs");
	let output = "";
	let code = 0;
	try {
		output = execFileSync(process.execPath, [script, "--check"], { encoding: "utf8" });
	} catch (error) {
		code = (error as { status: number }).status;
		output = String((error as { stdout: string }).stdout);
	}
	assert.match(output, /organization-proxy patch (already applied|not applied|skipped)/);
	assert.equal(code === 0, upstreamInspectionPatched(), "--check exits 0 exactly when the runtime carries the patch");
});

// The user's login window holds the proxy mode for minutes (docs/DESIGN.md §26.7): a command that needs
// the other mode fails at once with the reason, instead of waiting silently until the window closes.
test("a long holder of the proxy mode makes commands of the other mode fail at once, not wait", { skip: supported ? false : skipReason, timeout: 60_000 }, async () => {
	const sandbox = createSandbox();
	const local = { exec: localRunner() };
	const bwrapPath = chooseBwrapPath(undefined);
	const fs = { denyRead: [], allowWrite: ["/"], denyWrite: [] };
	const run = (inspect: boolean) => sandbox.exec("echo ran", process.cwd(), fs, { onData: () => {} }, (c, d, o) => local.exec(c, d, o), inspect);
	try {
		await sandbox.start(async () => ({ allowed: false, reason: "test" }), undefined, bwrapPath ? { bwrapPath } : {});
		await sandbox.withMode(
			false,
			async () => {
				const t0 = Date.now();
				await assert.rejects(run(true), /cannot switch to HTTP inspection mode while the test window is open.*the command was not run/);
				assert.ok(Date.now() - t0 < 5_000, "refused without waiting");
				assert.equal((await run(false)).exitCode, 0, "the held mode still runs commands");
			},
			"the test window",
		);
		assert.equal((await run(true)).exitCode, 0, "after the holder ends the switch happens");
		assert.equal(sandbox.inspecting(), true);
	} finally {
		await sandbox.stop();
	}
});
