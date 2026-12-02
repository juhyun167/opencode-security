// The web UI's server: which hosts it answers to, and access by the directory's key.
import assert from "node:assert/strict";
import { existsSync, statSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { reachesThisMachine } from "../src/web/guard.ts";
import { accessKey, accessLinks, linksFromElsewhere, linksText, networkAddresses, readAccessKey, readWebRecord, webKeyPath, writeWebRecord } from "../src/web/instance.ts";
import { WebServer } from "../src/web/server.ts";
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

test("the server answers to IP addresses of this machine only, and the link carries the directory's key", { skip: built }, async () => {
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

		const links = server.accessLinks();
		const key = /#k=(.+)$/.exec(links.local)![1]!;
		assert.equal(key, readAccessKey(t.dir));
		assert.equal(statSync(webKeyPath(t.dir)).mode & 0o777, 0o600);
		assert.equal(links.local, `http://127.0.0.1:${port}/#k=${key}`);
		assert.deepEqual(links.network, networkAddresses().map((a) => `http://${a}:${port}/#k=${key}`));
		assert.equal(linksText({ local: "L", network: ["N"] }), "L\nfrom another host: N");
		// The key is the page's token, and the link is the same every time.
		assert.equal((await call(port, "/api/runs", { headers: { authorization: `Bearer ${key}` } })).status, 200);
		assert.equal((await call(port, "/api/runs")).status, 401);
		assert.equal((await call(port, "/api/runs", { headers: { authorization: "Bearer wrong" } })).status, 401);
		assert.deepEqual(server.accessLinks(), links);
		assert.equal((await call(port, "/api/session", { method: "POST", body: "{}" })).status, 401, "one-time codes are gone");
	} finally {
		await server.stop();
		t.cleanup();
	}
});

test("the key outlives the server, and a reset ends earlier access at once", { skip: built }, async () => {
	const t = tempDb();
	const first = new WebServer({ cwd: t.dir, dbPath: t.path, assetsDir: ASSETS, version: "test" });
	let port = await first.start();
	const key = /#k=(.+)$/.exec(first.accessLinks().local)![1]!;
	await first.stop();
	assert.equal(readAccessKey(t.dir), key, "stopping keeps the key");
	const server = new WebServer({ cwd: t.dir, dbPath: t.path, assetsDir: ASSETS, version: "test" });
	port = await server.start();
	try {
		const auth = (k: string) => call(port, "/api/runs", { headers: { authorization: `Bearer ${k}` } });
		assert.equal((await auth(key)).status, 200, "a browser signed in before the restart still has access");

		// Another process (ocsec) reads the same key from the file: the record names a different live pid.
		assert.equal(await linksFromElsewhere(t.dir), undefined, "this process's own server is not elsewhere");
		const record = readWebRecord(t.dir)!;
		assert.equal((record as unknown as Record<string, unknown>).key, undefined, "the record holds no secret");
		writeWebRecord(t.dir, { ...record, pid: process.ppid });
		assert.deepEqual((await linksFromElsewhere(t.dir))?.links, accessLinks(port, key));
		writeWebRecord(t.dir, record);

		// Reset in this process.
		server.resetKey();
		const second = readAccessKey(t.dir)!;
		assert.notEqual(second, key);
		assert.equal((await auth(key)).status, 401);
		assert.equal((await auth(second)).status, 200);
		// Reset by another process: the file changes, and the server follows.
		await new Promise((r) => setTimeout(r, 20));
		const third = accessKey(t.dir, { reset: true });
		assert.equal((await auth(second)).status, 401);
		assert.equal((await auth(third)).status, 200);
		assert.equal(accessKey(t.dir), third, "asking again gives the stored key");
	} finally {
		await server.stop();
		t.cleanup();
	}
});

test("the sandbox counts this machine's network addresses as the web UI's", () => {
	for (const a of ["127.0.0.1", "localhost", "0.0.0.0", "::1", ...networkAddresses()]) assert.equal(reachesThisMachine(a), true, a);
	assert.equal(reachesThisMachine("203.0.113.7"), false);
	assert.equal(reachesThisMachine("example.com"), false);
});
