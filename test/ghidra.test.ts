// Ghidra integration: which endpoints workers may call, how calls are limited to opencode-security's
// programs, and the tools against a stand-in for the GhidraMCP server (HTTP over a Unix socket).
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { candidateServers, type GhidraEndpoint, probeGhidra } from "../src/ghidra/client.ts";
import { programRefusal } from "../src/ghidra/store.ts";
import { allowedEndpoints, endpointRefusal, ghidraCall, ghidraClose, ghidraOpen, ghidraReference, type GhidraToolDeps, reference, releaseSession } from "../src/ghidra/tool.ts";
import { ghidraAllowed, PolicyError, renderPolicy, validatePolicy } from "../src/policy/policy.ts";

const program = { name: "program", type: "string", source: "query", required: false };
const ep = (path: string, o: Partial<GhidraEndpoint> = {}): GhidraEndpoint => ({ path, method: "GET", description: "", category: "function", read_only: true, destructive: false, params: [program as never], ...o });

const SCHEMA: GhidraEndpoint[] = [
	ep("/get_xrefs_to", { category: "xref", description: "Cross-references to an address", params: [{ name: "address", type: "string", source: "query", required: true }, { name: "limit", type: "integer", source: "query", required: false }, program as never] }),
	ep("/rename_function", { method: "POST", read_only: false, description: "Rename a function", params: [{ name: "function", type: "string", source: "body", required: true, aliases: ["address"] }, { name: "new_name", type: "string", source: "body", required: true }, program as never] }),
	ep("/delete_function", { method: "POST", read_only: false, destructive: true }),
	ep("/run_script_inline", { method: "POST", read_only: false, category: "program", params: [{ name: "code", type: "string", source: "body", required: true }, program as never] }),
	ep("/delete_file", { method: "POST", read_only: false, destructive: true, category: "project", params: [{ name: "filePath", type: "string", source: "body", required: true }] }),
	ep("/list_open_programs", { category: "program", params: [] }),
	ep("/export_listing", { category: "listing", params: [{ name: "output_path", type: "string", source: "query", required: true }, program as never] }),
	ep("/diff_functions", { category: "documentation", params: [{ name: "program_a", type: "string", source: "query", required: true }, { name: "program_b", type: "string", source: "query", required: true }] }),
	ep("/convert_number", { category: "listing", params: [{ name: "text", type: "string", source: "query", required: true }] }),
	ep("/import_file", { method: "POST", read_only: false, category: "program", params: [{ name: "file_path", type: "string", source: "body", required: true }] }),
	ep("/close_program", { method: "POST", read_only: false, destructive: true, category: "program", params: [{ name: "name", type: "string", source: "body", required: true }] }),
];

test("only endpoints that read or annotate a named program are open to workers", () => {
	const allowed = allowedEndpoints(SCHEMA).map((e) => e.path);
	assert.deepEqual(allowed, ["/get_xrefs_to", "/rename_function", "/diff_functions", "/convert_number"]);
	const why = (p: string) => endpointRefusal(SCHEMA.find((e) => e.path === p)!);
	assert.match(why("/delete_function")!, /deletes/);
	assert.match(why("/run_script_inline")!, /outside the sandbox/);
	assert.match(why("/delete_file")!, /project/);
	assert.match(why("/list_open_programs")!, /other users/);
	assert.match(why("/export_listing")!, /file of this machine/);
});

test("reference finds endpoints by name and task and says why one is refused", () => {
	assert.match(reference(SCHEMA, "xrefs to address"), /^get_xrefs_to {2}\[xref\]\n.*\n {4}address\* \(string\)/);
	assert.match(reference(SCHEMA, "rename_function"), /changes the program/);
	assert.match(reference(SCHEMA, "run_script_inline"), /not available to workers/);
	assert.match(reference(SCHEMA, ""), /4 endpoints, by category/);
	assert.match(reference(SCHEMA, "zzz"), /No endpoint matches/);
});

test("a program must be in opencode-security's folder and copied in this directory", () => {
	const store = mkdtempSync(join(tmpdir(), "ocsec-gh-"));
	const sha = "a".repeat(64);
	mkdirSync(join(store, sha));
	writeFileSync(join(store, sha, "bin"), "x");
	assert.equal(programRefusal(`/opencode-security/${sha}/bin`, store), undefined);
	assert.match(programRefusal("/ls-aarch64", store)!, /not a program opened/);
	assert.match(programRefusal("ls-aarch64", store)!, /not a program opened/);
	assert.match(programRefusal(`/opencode-security/${sha}/../x`, store)!, /not a program opened/);
	assert.match(programRefusal(`/opencode-security/${"b".repeat(64)}/bin`, store)!, /not opened in this review directory/);
	rmSync(store, { recursive: true, force: true });
});

test("ghidra.use is a rule without destination fields", () => {
	const p = validatePolicy({ rules: [{ effect: "allow", action: "ghidra.use" }] });
	assert.equal(ghidraAllowed(p), true);
	assert.match(renderPolicy(p), /GHIDRA is allowed for workers/);
	assert.equal(ghidraAllowed(validatePolicy({ rules: [{ effect: "allow", action: "ghidra.use" }, { effect: "deny", action: "ghidra.use" }] })), false);
	assert.throws(() => validatePolicy({ rules: [{ effect: "allow", action: "ghidra.use", host: "a.com" } as never] }), PolicyError);
	assert.throws(() => validatePolicy({ rules: [{ effect: "allow", action: "ida.use" as never }] }), PolicyError);
});

// ── a stand-in server ───────────────────────────────────────────

interface Seen {
	method: string;
	path: string;
	query: Record<string, string>;
	body: any;
}

async function standIn(dir: string, opts: { project?: boolean } = {}): Promise<{ socket: string; seen: Seen[]; server: Server }> {
	const socket = join(dir, "ghidra-1.sock");
	const seen: Seen[] = [];
	const read = (req: IncomingMessage) =>
		new Promise<string>((resolve) => {
			let s = "";
			req.on("data", (c) => (s += c));
			req.on("end", () => resolve(s));
		});
	const server = createServer(async (req, res) => {
		const url = new URL(req.url ?? "/", "http://x");
		const raw = await read(req);
		const body = raw ? JSON.parse(raw) : undefined;
		const query = Object.fromEntries(url.searchParams);
		seen.push({ method: req.method ?? "", path: url.pathname, query, body });
		const send = (o: unknown) => res.end(JSON.stringify(o));
		if (url.pathname === "/mcp/health") return send({ status: "ok", server_kind: "headless", version: { plugin_version: "7.1.0", ghidra_version: "12.2" } });
		if (url.pathname === "/mcp/schema") return send({ tools: SCHEMA });
		if (url.pathname === "/get_project_info") return send({ has_project: opts.project !== false, project_name: "t" });
		if (url.pathname === "/import_file") return send({ success: true, path: `${body.project_folder}/${String(body.file_path).split("/").pop()}`, language: "x86:LE:64:default", function_count: 3, auto_analyzed: true, reused_existing: false });
		if (url.pathname === "/get_xrefs_to") return send(query.address === "0xbad" ? { error: "Address could not be resolved" } : { xrefs: "x".repeat(Number(query.limit ?? 10)) });
		return send({ success: true });
	});
	await new Promise<void>((resolve) => server.listen(socket, resolve));
	return { socket, seen, server };
}

test("the server is found by its socket; one without a project is not usable", async () => {
	const dir = mkdtempSync(join(tmpdir(), "ocsec-gh-"));
	assert.deepEqual(candidateServers(undefined, { GHIDRA_MCP_SOCKET_DIR: dir }), []);
	assert.match(((await probeGhidra(undefined, { GHIDRA_MCP_SOCKET_DIR: dir })) as { reason: string }).reason, /no GhidraMCP server is running.*systemctl --user start/);
	const a = await standIn(dir, { project: false });
	const r = await probeGhidra(undefined, { GHIDRA_MCP_SOCKET_DIR: dir });
	assert.equal(r.ok, false);
	assert.match((r as { reason: string }).reason, /no project open/);
	a.server.close();
	rmSync(dir, { recursive: true, force: true });
	const dir2 = mkdtempSync(join(tmpdir(), "ocsec-gh-"));
	const b = await standIn(dir2);
	const ok = await probeGhidra(undefined, { GHIDRA_MCP_SOCKET_DIR: dir2 });
	assert.equal(ok.ok, true);
	if (ok.ok) assert.deepEqual([ok.health.version, ok.health.ghidraVersion, ok.endpoints.length], ["7.1.0", "12.2", SCHEMA.length]);
	b.server.close();
	rmSync(dir2, { recursive: true, force: true });
});

test("open, call and close: copies, the forced program, refusals, and long output", async () => {
	const dir = mkdtempSync(join(tmpdir(), "ocsec-gh-"));
	const { seen, server } = await standIn(dir);
	const env = { GHIDRA_MCP_SOCKET_DIR: dir };
	const work = join(dir, "work");
	mkdirSync(work);
	writeFileSync(join(work, "target.bin"), "\x7fELF-not-really");
	let refusal: string | undefined;
	const deps = (sessionId: string): GhidraToolDeps => ({ server: () => probeGhidra(undefined, env), refusal: () => refusal, cwd: work, storeDir: join(dir, "store"), artifactDir: join(dir, "artifacts"), callTimeoutSeconds: 10, sessionId });
	const w1 = deps("w1");

	await assert.rejects(ghidraCall(w1, { endpoint: "get_xrefs_to", params: { address: "0x1" } }), /open the binary with security_ghidra_open first/);

	const opened = JSON.parse(await ghidraOpen(w1, { path: "target.bin" }));
	assert.match(opened.program, /^\/opencode-security\/[0-9a-f]{64}\/target\.bin$/);
	const imp = seen.find((s) => s.path === "/import_file")!;
	assert.equal(imp.body.file_path, join(dir, "store", opened.sha256, "target.bin"));
	assert.equal(imp.body.project_folder, `/opencode-security/${opened.sha256}`);
	assert.deepEqual(readdirSync(work), ["target.bin"]);

	// The program is filled in, and what the model passes as program is checked.
	await ghidraCall(w1, { endpoint: "/get_xrefs_to", params: { address: "0x1", limit: 5 } });
	assert.deepEqual(seen.at(-1), { method: "GET", path: "/get_xrefs_to", query: { address: "0x1", limit: "5", program: opened.program }, body: undefined });
	await assert.rejects(ghidraCall(w1, { endpoint: "get_xrefs_to", params: { address: "0x1" }, program: "/ls-aarch64" }), /not a program opened with security_ghidra_open/);
	await assert.rejects(ghidraCall(w1, { endpoint: "get_xrefs_to", params: { address: "0x1", program: "ls-aarch64" } }), /not a program opened/);
	await assert.rejects(ghidraCall(w1, { endpoint: "diff_functions", params: { program_a: opened.program, program_b: "/ls-aarch64" } }), /not a program opened/);
	await ghidraCall(w1, { endpoint: "diff_functions", params: { program_a: opened.program, program_b: opened.program } });
	assert.deepEqual(seen.at(-1)!.query, { program_a: opened.program, program_b: opened.program });

	// Body parameters and aliases of a changing endpoint.
	await ghidraCall(w1, { endpoint: "rename_function", params: { address: "0x10", new_name: "parse_header" } });
	assert.deepEqual(seen.at(-1), { method: "POST", path: "/rename_function", query: { program: opened.program }, body: { address: "0x10", new_name: "parse_header" } });

	// Refused before anything reaches the server.
	const before = seen.length;
	await assert.rejects(ghidraCall(w1, { endpoint: "run_script_inline", params: { code: "x" } }), /not available to workers: scripts run outside the sandbox/);
	await assert.rejects(ghidraCall(w1, { endpoint: "delete_function", params: {} }), /deletes or discards/);
	await assert.rejects(ghidraCall(w1, { endpoint: "close_program", params: { name: "/ls-aarch64" } }), /use security_ghidra_close/);
	await assert.rejects(ghidraCall(w1, { endpoint: "nope" }), /there is no endpoint "nope"/);
	await assert.rejects(ghidraCall(w1, { endpoint: "get_xrefs_to", params: { addr: "0x1" } }), /has no parameter "addr"; its parameters are: address\*, limit, program/);
	await assert.rejects(ghidraCall(w1, { endpoint: "get_xrefs_to", params: {} }), /needs address/);
	assert.equal(seen.filter((s, i) => i >= before && !s.path.startsWith("/mcp") && s.path !== "/get_project_info").length, 0);

	// The server's own error, and a long answer.
	await assert.rejects(ghidraCall(w1, { endpoint: "get_xrefs_to", params: { address: "0xbad" } }), /get_xrefs_to: Address could not be resolved/);
	const long = await ghidraCall(w1, { endpoint: "get_xrefs_to", params: { address: "0x1", limit: 40000 } });
	assert.match(long, /output cut at 30000 of \d+ characters; the whole output is in .*artifacts\/ghidra\/get_xrefs_to-/);
	assert.match(await ghidraReference(w1, { query: "xrefs" }), /get_xrefs_to/);

	// Without the rule nothing is passed on, but closing still works.
	refusal = "Ghidra is not allowed by policy v2 (no active allow ghidra.use rule)";
	await assert.rejects(ghidraCall(w1, { endpoint: "get_xrefs_to", params: { address: "0x1" } }), /not allowed by policy v2/);
	await assert.rejects(ghidraOpen(w1, { path: "target.bin" }), /not allowed by policy v2/);
	refusal = undefined;

	// A second worker holds the same program: it stays open until both let go.
	const w2 = deps("w2");
	await ghidraOpen(w2, { path: join(work, "target.bin") });
	assert.match(await ghidraClose(w1, {}), /another worker still uses it/);
	assert.equal(seen.some((s) => s.path === "/close_program"), false);
	assert.match(await ghidraClose(w2, {}), /Saved and closed/);
	assert.deepEqual(seen.at(-1)!.body, { name: opened.program, save: true });
	assert.deepEqual(releaseSession("w1"), []);

	server.close();
	rmSync(dir, { recursive: true, force: true });
});

test("ghidra.use is approved only while a usable server was found", async () => {
	const { tempDb } = await import("./helpers.ts");
	const { createRun } = await import("../src/core/store.ts");
	const { draftPolicyRequest } = await import("../src/engine/approval.ts");
	const { refreshGhidra, resetGhidraCache } = await import("../src/ghidra/client.ts");
	const t = tempDb();
	const run = createRun(t.db, { cwd: t.dir, request: "analyze a binary" } as never);
	const draft = () => draftPolicyRequest(t.db, run as never, { rules: [{ effect: "allow", action: "ghidra.use" }], reason: "static analysis of the binary" }, "front");
	resetGhidraCache();
	assert.throws(draft, /ghidra\.use cannot be approved: .*not checked yet/);
	const dir = mkdtempSync(join(tmpdir(), "ocsec-gh-"));
	const { socket, server } = await standIn(dir);
	assert.equal((await refreshGhidra(socket, { force: true })).ok, true);
	assert.match(draft().body, /GHIDRA is allowed for workers \(ghidra\.use\)/);
	server.close();
	assert.equal((await refreshGhidra(socket, { force: true })).ok, false);
	assert.throws(draft, /ghidra\.use cannot be approved: the Ghidra server at .* cannot be reached/);
	resetGhidraCache();
	t.cleanup();
	rmSync(dir, { recursive: true, force: true });
});
