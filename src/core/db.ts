// SQLite access shared by the opencode plugin, the sandbox hosts, the web UI, and ocsec.
// node:sqlite is loaded through createRequire so its ExperimentalWarning can be filtered
// without silencing other warnings (ocsec and the sandbox hosts share stderr with the terminal).
import { createRequire } from "node:module";
import { mkdirSync, statSync } from "node:fs";
import { dirname } from "node:path";
import type { DatabaseSync as DatabaseSyncType } from "node:sqlite";
import { ACTIVITY_SQL, EDGES_SQL, NOTES_SQL, REQUESTS_SQL, SCHEMA_SQL, SCHEMA_VERSION } from "./schema.ts";

export type Db = DatabaseSyncType;

let sqliteModule: typeof import("node:sqlite") | undefined;

function loadSqlite(): typeof import("node:sqlite") {
	if (sqliteModule) return sqliteModule;
	const original = process.emitWarning;
	process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
		const text = typeof warning === "string" ? warning : warning?.message;
		if (typeof text === "string" && text.includes("SQLite is an experimental feature")) return;
		return (original as (...args: unknown[]) => void).call(process, warning, ...rest);
	}) as typeof process.emitWarning;
	try {
		sqliteModule = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
	} finally {
		process.emitWarning = original;
	}
	return sqliteModule;
}

export interface OpenOptions {
	readOnly?: boolean;
}

/** Open (and migrate, unless read-only) the review database. */
export function openDb(path: string, options: OpenOptions = {}): Db {
	const { DatabaseSync } = loadSqlite();
	if (!options.readOnly) mkdirSync(dirname(path), { recursive: true });
	const db = new DatabaseSync(path, options.readOnly ? { readOnly: true } : {});
	db.exec("PRAGMA busy_timeout = 5000;");
	if (!options.readOnly) {
		db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;");
		migrate(db);
	}
	return db;
}

/** The identity of the file at a path (device and inode), or undefined when there is none. */
function fileId(path: string): string | undefined {
	try {
		const st = statSync(path);
		return `${st.dev}:${st.ino}`;
	} catch {
		return undefined;
	}
}

/**
 * A connection to the review database that follows the file at its path. A long-lived process must
 * not keep a connection to a file the user removed: SQLite goes on reading and writing the unlinked
 * file, and every other process opens a new one at the path, so the two see different records and
 * what the first one writes is lost when it exits. Every use checks the file's identity (one stat)
 * and, when the file is gone or another one has taken its place, closes the connection and tells
 * onReplaced; a new connection is opened at the path.
 */
export class DbHandle {
	private db: Db | undefined;
	private id: string | undefined;
	/** Counts the connections opened, so a reader can tell a new database from changes to the same one. */
	generation = 0;

	readonly path: string;
	private readonly opts: OpenOptions & { prepare?: () => void; onReplaced?: () => void };

	constructor(path: string, opts: OpenOptions & { prepare?: () => void; onReplaced?: () => void } = {}) {
		this.path = path;
		this.opts = opts;
	}

	/** The connection, opening (and for a writer, creating) the database when needed. A reader returns undefined while there is no file. */
	get(): Db | undefined {
		this.check();
		if (this.db) return this.db;
		if (this.opts.readOnly && !fileId(this.path)) return undefined;
		this.opts.prepare?.();
		const db = openDb(this.path, this.opts.readOnly ? { readOnly: true } : {});
		this.db = db;
		this.id = fileId(this.path);
		this.generation++;
		return db;
	}

	/** The connection if the database exists; never creates it. */
	peek(): Db | undefined {
		this.check();
		if (this.db) return this.db;
		return fileId(this.path) ? this.get() : undefined;
	}

	/** Whether a connection is open (after checking that its file is still the one at the path). */
	get open(): boolean {
		this.check();
		return !!this.db;
	}

	close(): void {
		const db = this.db;
		this.db = undefined;
		this.id = undefined;
		try {
			db?.close();
		} catch {
			// already closed
		}
	}

	private check(): void {
		if (!this.db || fileId(this.path) === this.id) return;
		this.close();
		this.opts.onReplaced?.();
	}
}

function migrate(db: Db): void {
	db.exec("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
	const row = db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string } | undefined;
	const current = row ? Number(row.value) : 0;
	if (current >= SCHEMA_VERSION) return;
	transaction(db, () => {
		db.exec(SCHEMA_SQL);
		// v4: the edges table of an older database does not accept the new relations. SQLite cannot
		// change a CHECK, so the table is rebuilt; nothing refers to it.
		const edges = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'edges'").get() as { sql: string } | undefined;
		if (edges && !edges.sql.includes("'contradicts'")) {
			db.exec("ALTER TABLE edges RENAME TO edges_v3");
			db.exec(EDGES_SQL.replace("CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst, rel);", ""));
			db.exec("INSERT INTO edges(run_id, src, dst, rel) SELECT run_id, src, dst, rel FROM edges_v3");
			db.exec("DROP TABLE edges_v3");
			db.exec("CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst, rel)");
		}
		// v6: pause (docs/DESIGN.md §31). New columns only; existing runs are not paused.
		const runCols = new Set((db.prepare("PRAGMA table_info(runs)").all() as Array<{ name: string }>).map((c) => c.name));
		if (!runCols.has("paused_at")) db.exec("ALTER TABLE runs ADD COLUMN paused_at TEXT");
		if (!runCols.has("paused_ms")) db.exec("ALTER TABLE runs ADD COLUMN paused_ms INTEGER NOT NULL DEFAULT 0");
		// v11: the front session's column had the name it had in pi-security.
		if (runCols.has("pi_session_id")) db.exec("ALTER TABLE runs RENAME COLUMN pi_session_id TO front_session_id");
		// v13: auto mode per run (docs/DESIGN.md §36). A new column only; existing runs have it off.
		if (!runCols.has("auto_mode")) db.exec("ALTER TABLE runs ADD COLUMN auto_mode INTEGER NOT NULL DEFAULT 0");
		numberNodes(db);
		// v9: the model of each usage record's latest reply. A new column only; earlier records have none.
		const usageCols = new Set((db.prepare("PRAGMA table_info(run_usage)").all() as Array<{ name: string }>).map((c) => c.name));
		if (!usageCols.has("model")) db.exec("ALTER TABLE run_usage ADD COLUMN model TEXT");
		// v11: the planner's notes were kind 'decision'; they are 'note' now, and entries name their
		// round (unknown for existing ones). The CHECK changes, so the table is rebuilt with the same
		// ids; nothing refers to it.
		const notes = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'run_notes'").get() as { sql: string } | undefined;
		if (notes && notes.sql.includes("'decision'")) {
			db.exec("DROP INDEX IF EXISTS idx_notes_run");
			db.exec("ALTER TABLE run_notes RENAME TO run_notes_v10");
			db.exec(NOTES_SQL);
			db.exec(
				"INSERT INTO run_notes(id, run_id, kind, author, text, state, created_at) SELECT id, run_id, CASE kind WHEN 'decision' THEN 'note' ELSE kind END, author, text, state, created_at FROM run_notes_v10",
			);
			db.exec("DROP TABLE run_notes_v10");
		}
		// v12: the front session became an actor of the activity record. SQLite cannot change a CHECK, so
		// the table is rebuilt with the same rows; nothing refers to it.
		const activity = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'run_activity'").get() as { sql: string } | undefined;
		if (activity && !activity.sql.includes("'front'")) {
			for (const index of ["idx_activity_run_rev", "idx_activity_run_at", "idx_activity_open"]) db.exec(`DROP INDEX IF EXISTS ${index}`);
			db.exec("ALTER TABLE run_activity RENAME TO run_activity_v11");
			db.exec(ACTIVITY_SQL);
			db.exec(
				"INSERT INTO run_activity(id, rev, run_id, intent_id, actor, kind, tool, summary, detail, state, at, ended_at, duration_ms) SELECT id, rev, run_id, intent_id, actor, kind, tool, summary, detail, state, at, ended_at, duration_ms FROM run_activity_v11",
			);
			db.exec("DROP TABLE run_activity_v11");
		}
		// v13: the user's login window is a request of its own (kind 'login'). The CHECK cannot be changed,
		// so the table is rebuilt with the same rows; nothing refers to it.
		const requests = db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'user_requests'").get() as { sql: string } | undefined;
		if (requests && !requests.sql.includes("'login'")) {
			db.exec("DROP INDEX IF EXISTS idx_requests_run");
			db.exec("ALTER TABLE user_requests RENAME TO user_requests_v12");
			db.exec(REQUESTS_SQL);
			db.exec(
				"INSERT INTO user_requests(id, run_id, kind, asked_by, title, body, payload, digest, state, answer, via, created_at, answered_at) SELECT id, run_id, kind, asked_by, title, body, payload, digest, state, answer, via, created_at, answered_at FROM user_requests_v12",
			);
			db.exec("DROP TABLE user_requests_v12");
		}
		db.prepare("INSERT INTO meta(key, value) VALUES ('schema_version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(
			String(SCHEMA_VERSION),
		);
	});
}

/**
 * v8: records are numbered from 1 per run and kind (docs/DESIGN.md §33). Existing records get their
 * numbers in the order they were made, and the record numbers in the event log are rewritten to them.
 * Runs made before this keep their intents' artifact directories under the old numbers.
 */
function numberNodes(db: Db): void {
	const cols = new Set((db.prepare("PRAGMA table_info(nodes)").all() as Array<{ name: string }>).map((c) => c.name));
	if (!cols.has("seq")) db.exec("ALTER TABLE nodes ADD COLUMN seq INTEGER NOT NULL DEFAULT 0");
	if (!db.prepare("SELECT 1 FROM meta WHERE key = 'intent_dirs_numbered_from_run'").get()) {
		const floor = Number((db.prepare("SELECT value FROM meta WHERE key = 'id_floor_runs'").get() as { value: string } | undefined)?.value ?? 0);
		const max = (db.prepare("SELECT COALESCE(MAX(id), 0) m FROM runs").get() as { m: number }).m;
		db.prepare("INSERT INTO meta(key, value) VALUES ('intent_dirs_numbered_from_run', ?)").run(String(Math.max(max, floor) + 1));
	}
	if (db.prepare("SELECT 1 FROM nodes WHERE seq = 0 LIMIT 1").get()) {
		db.exec(
			`UPDATE nodes SET seq = r.n FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY run_id, kind ORDER BY id) n FROM nodes) r WHERE nodes.id = r.id`,
		);
		const keys = new Map((db.prepare("SELECT id, kind, seq FROM nodes").all() as Array<{ id: number; kind: string; seq: number }>).map((n) => [n.id, n]));
		const update = db.prepare("UPDATE run_events SET summary = ? WHERE id = ?");
		for (const e of db.prepare("SELECT id, summary FROM run_events WHERE summary LIKE '%#%'").all() as Array<{ id: number; summary: string }>) {
			const summary = renumberSummary(e.summary, (id) => keys.get(id));
			if (summary !== e.summary) update.run(summary, e.id);
		}
	}
	db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_seq ON nodes(run_id, kind, seq)");
}

/**
 * An event summary with its record numbers changed from internal ids to the numbers shown. Only the
 * part opencode-security wrote is changed: what follows ": " or " [" is a title or reason someone wrote.
 */
export function renumberSummary(summary: string, key: (id: number) => { kind: string; seq: number } | undefined): string {
	const cut = summary.search(/: | \[/);
	const head = cut < 0 ? summary : summary.slice(0, cut);
	const renamed = head.replace(/(?:\b(goal|intent|fact|finding) )?#(\d+)/g, (match, _word: string | undefined, n: string, offset: number) => {
		if (/\b(run|event|step|policy) $/.test(head.slice(0, offset))) return match;
		const k = key(Number(n));
		return k ? `${k.kind} #${k.seq}` : match;
	});
	return cut < 0 ? renamed : renamed + summary.slice(cut);
}

export function nowIso(): string {
	return new Date().toISOString();
}

let txDepth = new WeakMap<Db, number>();

/**
 * Run fn inside BEGIN IMMEDIATE ... COMMIT. Nested calls join the outer transaction.
 * busy_timeout handles ordinary contention; a SQLITE_BUSY that still escapes is retried.
 */
export function transaction<T>(db: Db, fn: () => T): T {
	const depth = txDepth.get(db) ?? 0;
	if (depth > 0) return fn();
	for (let attempt = 0; ; attempt++) {
		try {
			db.exec("BEGIN IMMEDIATE");
		} catch (error) {
			if (attempt < 5 && isBusy(error)) {
				sleepSync(50 * (attempt + 1));
				continue;
			}
			throw error;
		}
		txDepth.set(db, 1);
		try {
			const result = fn();
			db.exec("COMMIT");
			return result;
		} catch (error) {
			try {
				db.exec("ROLLBACK");
			} catch {
				// already rolled back
			}
			throw error;
		} finally {
			txDepth.set(db, 0);
		}
	}
}

function isBusy(error: unknown): boolean {
	const message = error instanceof Error ? error.message : String(error);
	return /SQLITE_BUSY|database is locked/i.test(message);
}

function sleepSync(ms: number): void {
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Test helper: forget transaction bookkeeping (closed handles). */
export function resetTransactionState(): void {
	txDepth = new WeakMap();
}

export function parseJson<T>(text: string | null | undefined, fallback: T): T {
	if (!text) return fallback;
	try {
		return JSON.parse(text) as T;
	} catch {
		return fallback;
	}
}
