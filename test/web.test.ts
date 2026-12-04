// The web UI's server: which hosts it answers to, and access by the directory's key.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { reachesThisMachine, webUiRefusal } from "../src/web/guard.ts";
import { currentWebServer, startWeb, stopWeb } from "../src/web/host.ts";
import { accessLinks, linksFromElsewhere, linksText, networkAddresses, ping, readWebRecord, writeWebRecord } from "../src/web/instance.ts";
import { WebServer } from "../src/web/server.ts";
import { kickoffMessage } from "../src/prompts.ts";
import { tempDb } from "./helpers.ts";

const ASSETS = join(import.meta.dirname, "..", "dist", "web");
const built = existsSync(join(ASSETS, "manifest.json")) ? false : "the page is not built (node scripts/build-web.mjs)";

function call(port: number, path: string, opts: { method?: string; host?: string; headers?: Record<string, string>; body?: string; connect?: string } = {}): Promise<{ status: number; json: any }> {
	return new Promise((resolve, reject) => {
		const req = request({ host: opts.connect ?? "127.0.0.1", port, path, method: opts.method ?? "GET", headers: { host: opts.host ?? `127.0.0.1:${port}`, ...(opts.body ? { "content-type": "application/json" } : {}), ...opts.headers } }, (res) => {
			let body = "";
			res.on("data", (d) => (body += d));
			res.on("end", () => {
				let json: any;
				try {
					json = JSON.parse(body);
				} catch {
					json = undefined;
				}
				resolve({ status: res.statusCode ?? 0, json });
			});
		});
		req.on("error", reject);
		req.end(opts.body);
	});
}

test("the server answers to IP addresses of this machine only, and needs no key", { skip: built }, async () => {
	const t = tempDb();
	const server = new WebServer({ cwd: t.dir, dbPath: t.path, assetsDir: ASSETS, version: "test" });
	const port = await server.start();
	try {
		assert.equal((await call(port, "/api/ping")).status, 200);
		// A name, another port, or an address that is not this machine's: refused before anything else.
		for (const host of [`localhost:${port}`, `evil.example:${port}`, `127.0.0.1:${port + 1}`, `203.0.113.7:${port}`, "127.0.0.1"]) assert.equal((await call(port, "/api/ping", { host })).status, 421, host);
		const lan = networkAddresses()[0];
		if (lan) {
			assert.equal((await call(port, "/api/ping", { host: `${lan}:${port}`, connect: lan })).status, 200, "reached by a network address");
			// A page of another origin is refused; the page served under the same address is not.
			assert.equal((await call(port, "/api/ping", { host: `${lan}:${port}`, headers: { origin: `http://127.0.0.1:${port}` } })).status, 403);
			assert.equal((await call(port, "/api/ping", { host: `${lan}:${port}`, headers: { origin: `http://${lan}:${port}` } })).status, 200);
		}
		assert.equal((await call(port, "/api/ping", { headers: { origin: "http://evil.example" } })).status, 403);

		// No key: the address is all a page needs, on this machine and from other hosts.
		const links = server.accessLinks();
		assert.equal(links.local, `http://127.0.0.1:${port}/`);
		assert.deepEqual(links.network, networkAddresses().map((a) => `http://${a}:${port}/`));
		assert.equal(linksText({ local: "L", network: ["N"] }), "L\nfrom another host: N");
		assert.equal((await call(port, "/api/runs")).status, 200);
		assert.equal((await call(port, "/api/meta")).json.has_records, true);
		assert.equal((await call(port, "/api/runs", { headers: { origin: "http://evil.example" } })).status, 403, "other pages still cannot read the records");
		assert.equal((await call(port, "/api/runs", { host: `evil.example:${port}` })).status, 421, "nor a name that points here (DNS rebinding)");
		assert.equal((await call(port, "/api/runs", { method: "POST", body: "{}" })).status, 405, "the API is read-only");
		assert.ok(!existsSync(join(t.dir, ".opencode-security", "web-key")), "no key file is written");
	} finally {
		await server.stop();
		t.cleanup();
	}
});

test("another process finds the server by its record, and is given the same addresses", { skip: built }, async () => {
	const t = tempDb();
	const server = new WebServer({ cwd: t.dir, dbPath: t.path, assetsDir: ASSETS, version: "test" });
	const port = await server.start();
	try {
		assert.equal(await linksFromElsewhere(t.dir), undefined, "this process's own server is not elsewhere");
		const record = readWebRecord(t.dir)!;
		writeWebRecord(t.dir, { ...record, pid: process.ppid });
		assert.deepEqual((await linksFromElsewhere(t.dir))?.links, accessLinks(port));
		writeWebRecord(t.dir, record);
	} finally {
		await server.stop();
		t.cleanup();
	}
});

test("one process serves the web UIs of several directories at once", { skip: built }, async () => {
	const a = tempDb();
	const b = tempDb();
	try {
		const ra = await startWeb({ cwd: a.dir, dbPath: a.path, assetsDir: ASSETS });
		const rb = await startWeb({ cwd: b.dir, dbPath: b.path, assetsDir: ASSETS });
		assert.equal(ra.kind, "started");
		assert.equal(rb.kind, "started");
		if (ra.kind !== "started" || rb.kind !== "started") return;
		assert.notEqual(ra.server.port, rb.server.port);
		// Starting the second left the first as it was: serving, recorded, and known by its directory.
		assert.equal(await ping(ra.server.port), ra.server.instance);
		assert.equal(await ping(rb.server.port), rb.server.instance);
		assert.equal(readWebRecord(a.dir)?.port, ra.server.port);
		assert.equal(readWebRecord(b.dir)?.port, rb.server.port);
		assert.equal(currentWebServer(a.dir), ra.server);
		assert.equal(currentWebServer(b.dir), rb.server);
		assert.equal((await startWeb({ cwd: a.dir, dbPath: a.path, assetsDir: ASSETS })).kind, "running");
		assert.equal((await call(ra.server.port, "/api/meta")).json.cwd, a.dir, "each serves its own directory");
		assert.equal((await call(rb.server.port, "/api/meta")).json.cwd, b.dir);
		// The sandbox of a directory refuses that directory's port, from memory when the record is gone.
		assert.ok(await webUiRefusal(a.dir, "127.0.0.1", ra.server.port));

		// Stopping one directory's server leaves the other's.
		assert.equal(await stopWeb(a.dir), true);
		assert.equal(await stopWeb(a.dir), false);
		assert.equal(currentWebServer(a.dir), undefined);
		assert.equal(readWebRecord(a.dir), undefined);
		assert.equal(await ping(rb.server.port), rb.server.instance);
		assert.equal(currentWebServer(b.dir), rb.server);
	} finally {
		await stopWeb(a.dir);
		await stopWeb(b.dir);
		a.cleanup();
		b.cleanup();
	}
});

test("starts of one directory that overlap give one server", { skip: built }, async () => {
	const t = tempDb();
	try {
		const [one, two] = await Promise.all([startWeb({ cwd: t.dir, dbPath: t.path, assetsDir: ASSETS }), startWeb({ cwd: t.dir, dbPath: t.path, assetsDir: ASSETS })]);
		assert.ok(one.kind === "started" && two.kind === "started");
		if (one.kind !== "started" || two.kind !== "started") return;
		assert.equal(one.server, two.server);
		// A stop asked for while a start is under way stops the server that comes up.
		assert.equal(await stopWeb(t.dir), true);
		const again = startWeb({ cwd: t.dir, dbPath: t.path, assetsDir: ASSETS });
		assert.equal(await stopWeb(t.dir), true);
		assert.equal(currentWebServer(t.dir), undefined);
		const r = await again;
		assert.ok(r.kind === "started" && !r.server.running);
	} finally {
		await stopWeb(t.dir);
		t.cleanup();
	}
});

test("the sandbox counts this machine's network addresses as the web UI's", () => {
	for (const a of ["127.0.0.1", "localhost", "0.0.0.0", "::1", ...networkAddresses()]) assert.equal(reachesThisMachine(a), true, a);
	assert.equal(reachesThisMachine("203.0.113.7"), false);
	assert.equal(reachesThisMachine("example.com"), false);
});

test("the message that starts a run shows the web UI's addresses", () => {
	const text = kickoffMessage("Review the API", 3, "/work/app", "Web UI (read-only): http://127.0.0.1:47312/\nfrom another host: http://192.168.0.5:47312/");
	assert.match(text, /\[opencode-security\] Security review run #3 started in \/work\/app\.\nWeb UI \(read-only\): http:\/\/127\.0\.0\.1:47312\/\nfrom another host: http:\/\/192\.168\.0\.5:47312\/\nBegin scoping/);
	assert.doesNotMatch(kickoffMessage("Review the API", 3, "/work/app"), /Web UI/);
});
