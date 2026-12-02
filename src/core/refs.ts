// Record numbers that people and models see (docs/DESIGN.md §33). nodes.id is the internal key that
// edges, record bodies, and other tables refer to, and it is never shown. Each run numbers its goals,
// intents, facts, and findings separately from 1 (nodes.seq); labels, messages, reports, and tool
// inputs and outputs use that number together with the kind: "fact #7", "finding #2 (run #1)".
import type { Db } from "./db.ts";

/** An error whose message is meant for the model (tool result). */
export class ReviewError extends Error {}

export type NodeKind = "goal" | "intent" | "fact" | "finding";
export const NODE_KINDS: readonly NodeKind[] = ["goal", "intent", "fact", "finding"];

export interface NodeKey {
	id: number;
	run_id: number;
	kind: NodeKind;
	seq: number;
}

export function nodeKey(db: Db, id: number): NodeKey | undefined {
	return db.prepare("SELECT id, run_id, kind, seq FROM nodes WHERE id = ?").get(id) as NodeKey | undefined;
}

/** The number shown for a record; undefined when it no longer exists. */
export function seqOf(db: Db, id: number | null | undefined): number | undefined {
	if (id === null || id === undefined) return undefined;
	return (db.prepare("SELECT seq FROM nodes WHERE id = ?").get(id) as { seq: number } | undefined)?.seq;
}

/** The numbers shown for records, in order; records that no longer exist are left out. */
export function seqsOf(db: Db, ids: readonly number[] | null | undefined): number[] {
	return (ids ?? []).map((id) => seqOf(db, id)).filter((n): n is number => n !== undefined);
}

/** The internal id of a run's record with this kind and number. */
export function idOf(db: Db, runId: number, kind: NodeKind, seq: number): number | undefined {
	return (db.prepare("SELECT id FROM nodes WHERE run_id = ? AND kind = ? AND seq = ?").get(runId, kind, seq) as { id: number } | undefined)?.id;
}

/** "fact #7"; "fact #7 (run #1)" when the record belongs to another run than the one in view. */
export function nodeLabel(k: { kind: string; seq: number; run_id: number }, viewRunId?: number): string {
	const base = `${k.kind} #${k.seq}`;
	return viewRunId !== undefined && k.run_id !== viewRunId ? `${base} (run #${k.run_id})` : base;
}

export function labelOf(db: Db, id: number | null | undefined, viewRunId?: number): string {
	const k = id === null || id === undefined ? undefined : nodeKey(db, id);
	return k ? nodeLabel(k, viewRunId) : "a deleted record";
}

export function labelsOf(db: Db, ids: readonly number[], viewRunId?: number): string[] {
	return ids.map((id) => labelOf(db, id, viewRunId));
}

/** A record's author as shown: "worker:<intent id>" becomes "intent #3"; planner and user stay. */
export function authorLabel(db: Db, author: string): string {
	const m = /^worker:(\d+)$/.exec(author);
	return m ? labelOf(db, Number(m[1])) : author;
}

/**
 * Directory name of an intent's artifacts under runs/<run>/intents/. Runs made before records were
 * numbered per run keep the directories they have, named by the internal id.
 */
export function intentDirName(db: Db, intent: { id: number; run_id: number; seq: number }): string {
	return String(numberedSince(db, intent.run_id) ? intent.seq : intent.id);
}

/** Whether the run was made after records were numbered per run (schema v8); older runs had other numbers. */
export function numberedSince(db: Db, runId: number): boolean {
	const from = Number((db.prepare("SELECT value FROM meta WHERE key = 'intent_dirs_numbered_from_run'").get() as { value: string } | undefined)?.value ?? 1);
	return runId >= from;
}

interface ParsedRef {
	kind?: NodeKind;
	seq: number;
	run?: number;
}

/** "fact #7", "fact 7", "#7", "7", "fact #7 (run #1)", "run #1 fact #7", "fact #7 of run 1". */
export function parseRef(value: unknown): ParsedRef | undefined {
	if (typeof value === "number") return Number.isInteger(value) && value > 0 ? { seq: value } : undefined;
	if (typeof value !== "string") return undefined;
	let s = value.trim().toLowerCase().replace(/\s+/g, " ");
	let run: number | undefined;
	let m = /^run ?#?(\d+) ?[,:/]? ?(.+)$/.exec(s);
	if (m) {
		run = Number(m[1]);
		s = m[2]!;
	}
	m = /^(.+?) ?(?:\( ?run ?#?(\d+) ?\)|,? (?:(?:of|in|from) )?run ?#?(\d+))$/.exec(s);
	if (m) {
		const r = Number(m[2] ?? m[3]);
		if (run !== undefined && run !== r) return undefined;
		run = r;
		s = m[1]!;
	}
	m = /^(?:(goal|intent|fact|finding)s? ?)?#? ?(\d+)$/.exec(s);
	if (!m || Number(m[2]) < 1) return undefined;
	return { ...(m[1] ? { kind: m[1] as NodeKind } : {}), seq: Number(m[2]), ...(run !== undefined ? { run } : {}) };
}

export interface RefOptions {
	/** The run a number without "(run #N)" belongs to. */
	runId: number;
	kinds: readonly NodeKind[];
	/** Input field, for the error message. */
	field: string;
}

/**
 * The internal id of a record named in a tool input. A plain number is accepted where the field takes
 * one kind; where it takes several, the kind must be written ("fact #7"). Whether a record of another
 * run is acceptable is for the caller to decide.
 */
export function resolveRef(db: Db, value: unknown, opts: RefOptions): number {
	const p = parseRef(value);
	const forms = opts.kinds.map((k) => `"${k} #N"`).join(" or ");
	if (!p) throw new ReviewError(`${opts.field}: ${JSON.stringify(value)} is not a record number; write ${forms}, adding " (run #N)" for a record of another run`);
	const kind = p.kind ?? (opts.kinds.length === 1 ? opts.kinds[0] : undefined);
	if (!kind)
		throw new ReviewError(`${opts.field}: ${p.seq} does not say which record it is, since each kind is numbered from 1; write ${forms}, as in "${opts.kinds[0]} #${p.seq}"`);
	const runId = p.run ?? opts.runId;
	if (!opts.kinds.includes(kind)) throw new ReviewError(`${opts.field}: ${nodeLabel({ kind, seq: p.seq, run_id: runId }, opts.runId)} is a ${kind}; expected ${opts.kinds.join(" or ")}`);
	const id = idOf(db, runId, kind, p.seq);
	if (id === undefined) throw new ReviewError(`${opts.field}: there is no ${kind} #${p.seq} in run #${runId}`);
	return id;
}

export function resolveRefs(db: Db, values: readonly unknown[] | undefined, opts: RefOptions): number[] | undefined {
	return values?.map((v, i) => resolveRef(db, v, { ...opts, field: `${opts.field}[${i}]` }));
}
