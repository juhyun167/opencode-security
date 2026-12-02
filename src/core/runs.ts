// Run management: model usage per run and deleting a run with everything it produced
// (docs/DESIGN.md §19).
import { type Db, nowIso, transaction } from "./db.ts";
import { getRun, type RunRow, type RunStatus } from "./store.ts";

// ── usage ─────────────────────────────────────────────────────────

export interface Usage {
	input: number;
	output: number;
	cacheRead: number;
	cacheWrite: number;
	cost: number;
	turns: number;
}

export const ZERO_USAGE: Usage = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cost: 0, turns: 0 };

function sum(a: Usage, b: Usage): Usage {
	return {
		input: a.input + b.input,
		output: a.output + b.output,
		cacheRead: a.cacheRead + b.cacheRead,
		cacheWrite: a.cacheWrite + b.cacheWrite,
		cost: a.cost + b.cost,
		turns: a.turns + b.turns,
	};
}

function write(db: Db, runId: number, source: string, intentId: number | null, u: Usage, add: boolean, model?: string): void {
	if (!getRun(db, runId)) return; // deleted meanwhile
	// The model is that of the latest reply; a write that does not know it keeps what is recorded.
	db.prepare(
		`INSERT INTO run_usage(run_id, source, intent_id, input, output, cache_read, cache_write, cost, turns, updated_at, model)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)
     ON CONFLICT(run_id, source) DO UPDATE SET
       input = ${add ? "input + " : ""}excluded.input, output = ${add ? "output + " : ""}excluded.output,
       cache_read = ${add ? "cache_read + " : ""}excluded.cache_read, cache_write = ${add ? "cache_write + " : ""}excluded.cache_write,
       cost = ${add ? "cost + " : ""}excluded.cost, turns = ${add ? "turns + " : ""}excluded.turns, updated_at = excluded.updated_at,
       model = COALESCE(excluded.model, model)`,
	).run(runId, source, intentId, u.input, u.output, u.cacheRead, u.cacheWrite, u.cost, u.turns, nowIso(), model ?? null);
}

/** Add one model reply to a usage record: "planner" for planner rounds and the front session, "worker:<session>" for a worker. */
export function addUsage(db: Db, runId: number, source: string, intentId: number | null, u: Usage, model?: string): void {
	write(db, runId, source, intentId, u, true, model);
}

/** Add one planner reply to the run's planner usage. */
export function addPlannerUsage(db: Db, runId: number, u: Usage, model?: string): void {
	write(db, runId, "planner", null, u, true, model);
}

export interface UsageShare {
	actor: "planner" | "worker";
	intent_id: number | null;
	usage: Usage;
	/** Counted from the worker's live record: the worker has not ended yet. */
	live: boolean;
	updated_at: string;
}

export function usageShares(db: Db, runId: number): UsageShare[] {
	const rows = db.prepare("SELECT * FROM run_usage WHERE run_id = ?").all(runId) as Array<Record<string, any>>;
	const by = new Map<string, UsageShare>();
	for (const r of rows) {
		const planner = r.source === "planner";
		const key = planner ? "planner" : `intent:${r.intent_id ?? r.source}`;
		const u: Usage = { input: r.input, output: r.output, cacheRead: r.cache_read, cacheWrite: r.cache_write, cost: r.cost, turns: r.turns };
		const was = by.get(key);
		const live = String(r.source).startsWith("live:");
		by.set(key, {
			actor: planner ? "planner" : "worker",
			intent_id: planner ? null : (r.intent_id ?? null),
			usage: was ? sum(was.usage, u) : u,
			live: (was?.live ?? false) || live,
			updated_at: was && was.updated_at > r.updated_at ? was.updated_at : r.updated_at,
		});
	}
	return [...by.values()].sort((a, b) => b.usage.cost - a.usage.cost || b.usage.input + b.usage.output - (a.usage.input + a.usage.output));
}

/** The models a run's replies came from (schema v9); empty for runs recorded before that. */
export interface RunModels {
	/** The model of the planner's latest reply. */
	planner: string | null;
	/** The models of the workers running now, or of the workers that ran last when none does; latest reply first. */
	workers: string[];
}

export function runModels(db: Db, runId: number): RunModels {
	const rows = (db.prepare("SELECT * FROM run_usage WHERE run_id = ? ORDER BY updated_at DESC").all(runId) as Array<Record<string, any>>).filter((r) => typeof r.model === "string" && r.model);
	const workers = rows.filter((r) => r.source !== "planner");
	const live = workers.filter((r) => String(r.source).startsWith("live:"));
	// Without a running worker, the latest worker's model is the one a new worker would most likely use.
	const shown = live.length ? live : workers.slice(0, 1);
	return { planner: (rows.find((r) => r.source === "planner")?.model as string | undefined) ?? null, workers: [...new Set(shown.map((r) => r.model as string))] };
}

export interface RunUsage {
	/** False for runs from before usage was recorded (schema v3). */
	recorded: boolean;
	total: Usage;
	planner: Usage;
	workers: Usage;
	workerSessions: number;
	/** Worker sessions still running whose count so far is included. */
	liveSessions: number;
}

export function runUsage(db: Db, runId: number): RunUsage {
	const rows = db.prepare("SELECT * FROM run_usage WHERE run_id = ?").all(runId) as Array<Record<string, any>>;
	let planner = ZERO_USAGE;
	let workers = ZERO_USAGE;
	for (const r of rows) {
		const u: Usage = { input: r.input, output: r.output, cacheRead: r.cache_read, cacheWrite: r.cache_write, cost: r.cost, turns: r.turns };
		if (r.source === "planner") planner = sum(planner, u);
		else workers = sum(workers, u);
	}
	const live = rows.filter((r) => String(r.source).startsWith("live:")).length;
	return { recorded: rows.length > 0, total: sum(planner, workers), planner, workers, workerSessions: rows.filter((r) => r.source !== "planner").length, liveSessions: live };
}

// ── listing ───────────────────────────────────────────────────────

export function allRuns(db: Db): RunRow[] {
	return db.prepare("SELECT * FROM runs ORDER BY id DESC").all() as unknown as RunRow[];
}

// ── deletion ──────────────────────────────────────────────────────

export interface DeletedRun {
	id: number;
	status: RunStatus;
	findings: number;
	facts: number;
	intents: number;
	components: number;
	/** Intents of other runs that started from this run's records (their link to it goes away). */
	laterIntents: number;
}

/** What deleting a run would remove from the DB (for the confirmation prompt). */
export function deletionPreview(db: Db, runId: number): DeletedRun | undefined {
	const run = getRun(db, runId);
	if (!run) return undefined;
	const count = (kind: string) => (db.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = ?").get(runId, kind) as { c: number }).c;
	const laterIntents = (
		db
			.prepare(
				`SELECT COUNT(DISTINCT e.src) c FROM edges e JOIN nodes d ON d.id = e.dst JOIN nodes s ON s.id = e.src
         WHERE e.rel = 'derived_from' AND d.run_id = ? AND s.run_id <> ?`,
			)
			.get(runId, runId) as { c: number }
	).c;
	return {
		id: run.id,
		status: run.status,
		findings: count("finding"),
		facts: count("fact"),
		intents: count("intent"),
		components: removableComponents(db, runId).length,
		laterIntents,
	};
}

/** Components only this run recorded or referred to. Others keep the components they use and their parents. */
function removableComponents(db: Db, runId: number): number[] {
	const used = (
		db
			.prepare(
				`SELECT component_id id FROM run_components WHERE run_id = ?
         UNION SELECT nc.component_id FROM node_components nc JOIN nodes n ON n.id = nc.node_id WHERE n.run_id = ?
         UNION SELECT id FROM components WHERE first_run_id = ?`,
			)
			.all(runId, runId, runId) as Array<{ id: number }>
	).map((r) => r.id);
	if (!used.length) return [];
	const kept = new Set(
		(
			db
				.prepare(
					`SELECT component_id id FROM run_components WHERE run_id <> ?
           UNION SELECT nc.component_id FROM node_components nc JOIN nodes n ON n.id = nc.node_id WHERE n.run_id <> ?`,
				)
				.all(runId, runId) as Array<{ id: number }>
		).map((r) => r.id),
	);
	const parent = db.prepare("SELECT parent_id p FROM components WHERE id = ?");
	for (const id of [...kept]) {
		let p = (parent.get(id) as { p: number | null } | undefined)?.p;
		for (let guard = 0; p && !kept.has(p) && guard < 16; guard++) {
			kept.add(p);
			p = (parent.get(p) as { p: number | null } | undefined)?.p;
		}
	}
	return used.filter((id) => !kept.has(id));
}

/**
 * Delete a run and everything recorded for it: nodes (and their search index entries), events, policies,
 * usage, components no other run uses, and component relations it introduced. Returns what was removed.
 * The caller removes the run's files and sessions, and decides whether a live run may be deleted.
 */
export function deleteRun(db: Db, runId: number): DeletedRun {
	return transaction(db, () => {
		const preview = deletionPreview(db, runId);
		if (!preview) throw new Error(`run #${runId} does not exist`);
		// Keep the highest ids in use so they are not given out again (store.ts nextId).
		for (const table of ["runs", "nodes"] as const) {
			const max = (db.prepare(`SELECT COALESCE(MAX(id), 0) m FROM ${table}`).get() as { m: number }).m;
			db.prepare(
				"INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = MAX(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER))",
			).run(`id_floor_${table}`, String(max));
		}
		const removable = removableComponents(db, runId);
		db.prepare("DELETE FROM component_edges WHERE first_run_id = ?").run(runId);
		// Deleting nodes directly fires the trigger that removes them from the search index.
		db.prepare("DELETE FROM nodes WHERE run_id = ?").run(runId);
		if (removable.length) {
			db.prepare(`UPDATE components SET parent_id = NULL WHERE parent_id IN (${removable.map(() => "?").join(",")})`).run(...removable);
			db.prepare(`DELETE FROM components WHERE id IN (${removable.map(() => "?").join(",")})`).run(...removable);
		}
		db.prepare(
			"UPDATE components SET first_run_id = (SELECT MIN(run_id) FROM run_components rc WHERE rc.component_id = components.id AND rc.run_id <> ?) WHERE first_run_id = ?",
		).run(runId, runId);
		db.prepare(
			"UPDATE components SET last_run_id = (SELECT MAX(run_id) FROM run_components rc WHERE rc.component_id = components.id AND rc.run_id <> ?) WHERE last_run_id = ?",
		).run(runId, runId);
		db.prepare("DELETE FROM runs WHERE id = ?").run(runId);
		db.prepare("DELETE FROM meta WHERE key = ?").run(`run_language:${runId}`);
		return { ...preview, components: removable.length };
	});
}
