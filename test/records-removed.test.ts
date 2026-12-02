// The user removes .opencode-security/ while processes hold the review database open: every
// connection follows the file at the path, so no process keeps reading or writing the removed one.
import assert from "node:assert/strict";
import { existsSync, rmSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { DEFAULT_CONFIG } from "../src/config.ts";
import { DbHandle, openDb } from "../src/core/db.ts";
import { dataDir, dbPathOf } from "../src/core/paths.ts";
import { createRun, defineRun, setRunStatus } from "../src/core/store.ts";
import { Engine, type EngineHost } from "../src/engine/engine.ts";
import { readAccessKey, readWebRecord } from "../src/web/instance.ts";
import { WebServer } from "../src/web/server.ts";
import { confirm, tempDir } from "./helpers.ts";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ASSETS = join(import.meta.dirname, "..", "dist", "web");
const built = existsSync(join(ASSETS, "manifest.json")) ? false : "the page is not built (node scripts/build-web.mjs)";
const runCount = (db: { prepare(sql: string): { get(): unknown } }) => (db.prepare("SELECT COUNT(*) c FROM runs").get() as { c: number }).c;

test("a handle opens the database again when its file was removed or replaced, and says so once", () => {
	const t = tempDir();
	try {
		const path = dbPathOf(t.dir);
		let replaced = 0;
		const writer = new DbHandle(path, { onReplaced: () => replaced++ });
		const reader = new DbHandle(path, { readOnly: true });
		assert.equal(reader.get(), undefined, "a reader waits for the file");
		const first = writer.get()!;
		const old = createRun(first, { request: "old", sessionId: "s" });
		setRunStatus(first, old.id, "completed", "system", "done");
		assert.equal(runCount(reader.get()!), 1);
		assert.equal(writer.generation, 1);

		rmSync(dataDir(t.dir), { recursive: true, force: true });
		assert.equal(writer.peek(), undefined, "peek does not create the database");
		assert.equal(replaced, 1);
		assert.equal(reader.get(), undefined, "the reader does not go on reading the removed file");

		// What is written now lands in the file at the path, which every other process opens.
		const second = writer.get()!;
		assert.notEqual(second, first);
		assert.equal(writer.generation, 2);
		createRun(second, { request: "new", sessionId: "s" });
		const other = openDb(path, { readOnly: true });
		assert.equal(runCount(other), 1);
		other.close();
		assert.equal(runCount(reader.get()!), 1);
		assert.equal(replaced, 1, "told once per removal");

		// Another file taking the place of the open one counts as a removal too.
		const swap = join(t.dir, "other.db");
		openDb(swap).close();
		rmSync(path, { force: true });
		rmSync(`${path}-wal`, { force: true });
		rmSync(`${path}-shm`, { force: true });
		openDb(path).close();
		assert.equal(runCount(writer.get()!), 0);
		assert.equal(replaced, 2);
		writer.close();
		reader.close();
	} finally {
		t.cleanup();
	}
});

test("the engine forgets the runs of removed records and starts nothing for them", async () => {
	const t = tempDir();
	const sessions: string[] = [];
	const interrupted: string[] = [];
	const host: EngineHost = {
		createSession: async () => {
			const id = `ses_${sessions.length + 1}`;
			sessions.push(id);
			return id;
		},
		prompt: async () => {},
		interrupt: async (id) => void interrupted.push(id),
		notifyFront: async () => {},
		frontModel: async () => ({ providerID: "anthropic", id: "claude-haiku-5-5" }),
		startSidecar: async () => undefined,
		stopSidecar: () => {},
	};
	let engine: Engine | undefined;
	const records = new DbHandle(dbPathOf(t.dir), { onReplaced: () => engine?.recordsRemoved() });
	const config = { ...DEFAULT_CONFIG, wakeDebounceMs: 0 };
	engine = new Engine({ cwd: t.dir, db: () => records.get()!, host, config: () => config });
	try {
		const { run } = await engine.startRun({ request: "Review the admin API", frontSessionId: "front", sandbox: { enforced: true } });
		confirm(records.get()!, run.id);
		defineRun(records.get()!, run.id, { scope: { targets: [{ kind: "repository", locator: t.dir }], modes: ["source_review"] }, goals: [{ text: "Authorization", success_criteria: "reviewed" }] });
		engine.onDefined();
		await sleep(50);
		assert.ok(engine.roundRunning(), "a planner round runs");
		const started = sessions.length;

		rmSync(dataDir(t.dir), { recursive: true, force: true });
		assert.equal(engine.liveRun(), undefined);
		assert.ok(!engine.roundRunning(), "the round of the removed run is forgotten");
		// Events of the old sessions and new triggers find nothing to work on.
		await engine.onSessionEnd(sessions[0]!);
		engine.trigger({ notice: "late" });
		await sleep(50);
		assert.equal(sessions.length, started, "no session is started for the removed run");
		assert.equal(runCount(records.get()!), 0, "nothing of the removed run is written to the new database");
	} finally {
		await engine.shutdown().catch(() => {});
		records.close();
		t.cleanup();
	}
});

function call(port: number, path: string, key?: string): Promise<{ status: number; json: any }> {
	return new Promise((resolve, reject) => {
		const req = request({ host: "127.0.0.1", port, path, headers: { host: `127.0.0.1:${port}`, ...(key ? { authorization: `Bearer ${key}` } : {}) } }, (res) => {
			let body = "";
			res.on("data", (d) => (body += d));
			res.on("end", () => resolve({ status: res.statusCode ?? 0, json: body ? JSON.parse(body) : undefined }));
		});
		req.on("error", reject);
		req.end();
	});
}

test("the web UI reads the new database after the records were removed, and writes its record again", { skip: built }, async () => {
	const t = tempDir();
	const path = dbPathOf(t.dir);
	const writer = openDb(path);
	const old = createRun(writer, { request: "old", sessionId: "s" });
	setRunStatus(writer, old.id, "completed", "system", "done");
	const server = new WebServer({ cwd: t.dir, dbPath: path, assetsDir: ASSETS, version: "test", pollMs: 50 });
	const port = await server.start();
	try {
		let key = readAccessKey(t.dir)!;
		assert.equal((await call(port, "/api/meta", key)).json.default_run, old.id);

		writer.close();
		rmSync(dataDir(t.dir), { recursive: true, force: true });
		await sleep(200);
		assert.equal(readWebRecord(t.dir)?.port, port, "the record is written again, so the sandbox and other processes find the server");
		key = readAccessKey(t.dir)!;
		assert.equal((await call(port, "/api/meta", key)).json.has_records, false, "the removed records are not shown");

		const fresh = openDb(path);
		createRun(fresh, { request: "new", sessionId: "s" });
		fresh.close();
		await sleep(200);
		const meta = (await call(port, "/api/meta", key)).json;
		assert.equal(meta.has_records, true);
		assert.equal(meta.live_run, 1, "the run of the new database is shown");
	} finally {
		await server.stop();
		t.cleanup();
	}
});
