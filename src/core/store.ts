// Repository functions over the review record. Every mutation runs in one transaction and
// appends a run_events row, which the UI poller and the wake service use as a change cursor.
import { closeOpenActivity } from "./activity.ts";
import { resolve } from "node:path";
import {
	COMPONENT_RELATIONS,
	type ComponentKind,
	type ComponentRelation,
	isComponentKind,
	LocatorError,
	parseComponent,
} from "./components.ts";
import { type Db, nowIso, parseJson, transaction } from "./db.ts";
import { getStoredLabels } from "./labels.ts";
import { languageName } from "./language.ts";
import { decideHttp, decideNet, type Policy, storedPolicy } from "../policy/policy.ts";
import { checkCwe } from "../report/cwe.ts";
import { labelOf, labelsOf, type NodeKind, nodeLabel, ReviewError } from "./refs.ts";
import { exactFamily, exactType, FINDING_TYPE_HELP, normalizeCwe, typeFromCwe, typesOfFamily } from "../report/types.ts";

// ── types ───────────────────────────────────────────────────────

export type RunStatus = "scoping" | "active" | "needs_attention" | "completed" | "aborted";
export const LIVE_STATUSES: readonly RunStatus[] = ["scoping", "active", "needs_attention"];
export { type NodeKind, ReviewError } from "./refs.ts";
export type IntentState = "open" | "queued" | "running" | "done" | "blocked" | "exhausted" | "failed" | "cancelled";
export const TERMINAL_INTENT_STATES: readonly IntentState[] = ["done", "blocked", "exhausted", "failed", "cancelled"];
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];
export const INTENT_METHODS = ["source_review", "behavioral_test", "configuration_review", "mixed"] as const;
export type IntentMethod = (typeof INTENT_METHODS)[number];

export interface RunRow {
	id: number;
	request: string;
	status: RunStatus;
	front_session_id: string | null;
	created_at: string;
	scope_confirmed_at: string | null;
	pending_confirmation: string | null;
	ended_at: string | null;
	end_reason: string | null;
	report_path: string | null;
	/** Set while the run is paused (docs/DESIGN.md §31). Absent in a database not yet migrated. */
	paused_at?: string | null;
	/** Time spent paused before the current pause; not counted as run time. */
	paused_ms?: number;
	/** 1 while the run is in auto mode (docs/DESIGN.md §36). Absent in a database not yet migrated. */
	auto_mode?: number;
}

export interface NodeRow<B = Record<string, any>> {
	/** Internal key; never shown. */
	id: number;
	run_id: number;
	kind: NodeKind;
	/** The number shown: from 1 per run and kind (docs/DESIGN.md §33). */
	seq: number;
	state: string;
	title: string;
	body: B;
	author: string;
	created_at: string;
	updated_at: string;
}

export interface ScopeTarget {
	kind: string;
	locator: string;
	notes?: string;
}

export interface ScopeInput {
	targets: ScopeTarget[];
	modes: string[];
	in_scope?: string[];
	out_of_scope?: string[];
	assumptions?: string[];
}

export interface Scope extends Required<ScopeInput> {
	confirmation: Confirmation;
}

export interface Confirmation {
	tool_call_id: string;
	questions: unknown;
	answers: string;
	at: string;
}

export interface PlanStepInput {
	text: string;
	status?: "pending" | "in_progress" | "done" | "dropped";
	intent_ids?: number[];
}

export interface PlanStep {
	id: number;
	ord: number;
	text: string;
	status: string;
	intent_ids: number[];
}

const fail = (message: string): never => {
	throw new ReviewError(message);
};

// ── row helpers ─────────────────────────────────────────────────

type Row = Record<string, any>;

function toNode(row: Row | undefined): NodeRow | undefined {
	if (!row) return undefined;
	return { ...(row as NodeRow), body: parseJson(row.body as string, {}) };
}

export function addEvent(db: Db, runId: number, kind: string, actor: string, summary: string, nodeId?: number | null): number {
	const r = db
		.prepare("INSERT INTO run_events(run_id, at, kind, node_id, actor, summary) VALUES (?,?,?,?,?,?)")
		.run(runId, nowIso(), kind, nodeId ?? null, actor, truncate(summary, 300));
	return Number(r.lastInsertRowid);
}

export function truncate(text: string, max: number): string {
	const s = String(text ?? "");
	return s.length <= max ? s : `${s.slice(0, max - 1)}…`;
}

/**
 * Next id for runs or nodes. SQLite reuses the highest id after a delete; ids of deleted runs are never
 * given out again, so a new record cannot be mistaken for a deleted one (docs/DESIGN.md §19.3).
 */
export function nextId(db: Db, table: "runs" | "nodes"): number | null {
	const floor = db.prepare("SELECT value FROM meta WHERE key = ?").get(`id_floor_${table}`) as { value: string } | undefined;
	if (!floor) return null;
	const max = (db.prepare(`SELECT COALESCE(MAX(id), 0) m FROM ${table}`).get() as { m: number }).m;
	return Math.max(max, Number(floor.value)) + 1;
}

function insertNode(db: Db, runId: number, kind: NodeKind, state: string, title: string, body: object, author: string): number {
	const now = nowIso();
	const r = db
		.prepare(
			"INSERT INTO nodes(id, run_id, kind, seq, state, title, body, author, created_at, updated_at) VALUES (?,?,?,(SELECT COALESCE(MAX(seq), 0) + 1 FROM nodes WHERE run_id = ? AND kind = ?),?,?,?,?,?,?)",
		)
		.run(nextId(db, "nodes"), runId, kind, runId, kind, state, truncate(title.trim(), 300), JSON.stringify(body), author, now, now);
	return Number(r.lastInsertRowid);
}

function addEdge(db: Db, runId: number, src: number, rel: string, dst: number): void {
	if (src === dst) return;
	db.prepare("INSERT OR IGNORE INTO edges(run_id, src, dst, rel) VALUES (?,?,?,?)").run(runId, src, dst, rel);
}

export function getNodeRow(db: Db, id: number): NodeRow | undefined {
	return toNode(db.prepare("SELECT * FROM nodes WHERE id = ?").get(id) as Row | undefined);
}

function updateNode(db: Db, id: number, patch: { state?: string; body?: Record<string, unknown> }): void {
	const node = getNodeRow(db, id) ?? fail(`node #${id} not found`);
	const body = patch.body ? { ...node.body, ...patch.body } : node.body;
	db.prepare("UPDATE nodes SET state = ?, body = ?, updated_at = ? WHERE id = ?").run(
		patch.state ?? node.state,
		JSON.stringify(body),
		nowIso(),
		id,
	);
}

/**
 * A node of this run. otherRun explains, for a node that exists in another run, why it cannot be used
 * here and what to do instead (docs/DESIGN.md §20).
 */
function requireNode(db: Db, runId: number, id: number, kinds: NodeKind[], label: string, otherRun?: (node: NodeRow) => string): NodeRow {
	const node = getNodeRow(db, id);
	if (node && node.run_id !== runId && otherRun) fail(otherRun(node));
	if (!node) fail(`${label}: the record does not exist`);
	if (node!.run_id !== runId) fail(`${label}: ${nodeLabel(node!, runId)} does not belong to run #${runId}`);
	if (!kinds.includes(node!.kind)) fail(`${label}: ${nodeLabel(node!)} is a ${node!.kind}, expected ${kinds.join(" or ")}`);
	return node!;
}

function linkComponents(db: Db, runId: number, nodeId: number, componentIds: number[] | undefined, role: string): void {
	for (const cid of unique(componentIds ?? [])) {
		const exists = db.prepare("SELECT 1 FROM components WHERE id = ?").get(cid);
		if (!exists) fail(`component #${cid} does not exist; register it with security_upsert_components first`);
		db.prepare("INSERT OR IGNORE INTO node_components(node_id, component_id, role) VALUES (?,?,?)").run(nodeId, cid, role);
		db.prepare("INSERT OR IGNORE INTO run_components(run_id, component_id) VALUES (?,?)").run(runId, cid);
	}
}

/** Host and port of a web component's origin; undefined for other kinds and placeholder origins. */
export function componentNetTarget(naturalKey: string): { host: string; port: number; origin: string; method?: string; path?: string } | undefined {
	const m = /([a-z][a-z0-9+.-]*):\/\/([^/\s]+)/i.exec(naturalKey);
	if (!m) return undefined;
	// Endpoints are recorded as "METHOD scheme://host/path" (ids in the path templated as {id}).
	const endpoint = /^([A-Z][A-Z0-9_-]*)\s+[a-z][a-z0-9+.-]*:\/\/[^/\s]+(\/\S*)?$/.exec(naturalKey.trim());
	try {
		const url = new URL(`${m[1]}://${m[2]}`);
		const scheme = url.protocol.replace(":", "");
		const port = url.port ? Number(url.port) : scheme === "https" || scheme === "wss" ? 443 : scheme === "http" || scheme === "ws" ? 80 : undefined;
		if (!url.hostname || port === undefined) return undefined;
		return { host: url.hostname, port, origin: `${scheme}://${m[2]}`, ...(endpoint ? { method: endpoint[1]!, path: endpoint[2] || "/" } : {}) };
	} catch {
		return undefined;
	}
}

function currentPolicy(db: Db, runId: number): Policy | undefined {
	const row = db.prepare("SELECT policy FROM run_policies WHERE run_id = ? ORDER BY version DESC LIMIT 1").get(runId) as { policy: string } | undefined;
	return row ? storedPolicy(parseJson(row.policy, { rules: [] })) : undefined;
}

/**
 * Refuse intents that target a web component the approved policy forbids. Only decisions that do not
 * depend on DNS are enforced here (explicit deny rules, or default deny when the policy has no cidr
 * rules); the sandbox makes the final decision for every connection anyway.
 */
function checkIntentTargets(db: Db, runId: number, componentIds: number[] | undefined, where: string): void {
	const policy = currentPolicy(db, runId);
	if (!policy) return;
	const hasCidr = policy.rules.some((r) => !r.disabled && r.cidr);
	for (const cid of unique(componentIds ?? [])) {
		const row = db.prepare("SELECT natural_key FROM components WHERE id = ?").get(cid) as { natural_key: string } | undefined;
		const target = row ? componentNetTarget(row.natural_key) : undefined;
		if (!target) continue;
		// An endpoint with a known method and path is decided as a request; "{id}" stands for one segment.
		const d =
			target.method && target.path
				? decideHttp(policy, { host: target.host, port: target.port, method: target.method, target: target.path.replace(/\{[^/}]*\}/g, "x") })
				: decideNet(policy, target);
		if (!d.allowed && (d.ruleId || !hasCidr))
			fail(
				`${where}: component #${cid} (${target.method ? `${target.method} ` : ""}${target.origin}${target.path ?? ""}) is outside the approved policy: ${d.reason}. Do not create intents for it; if the user wants it reviewed, propose a policy change with security_request_policy_approval.`,
			);
	}
}

function unique<T>(items: T[]): T[] {
	return [...new Set(items)];
}

function nonEmpty(value: unknown, label: string): string {
	if (typeof value !== "string" || !value.trim()) fail(`${label} is required`);
	return (value as string).trim();
}

// ── runs ────────────────────────────────────────────────────────

export function getRun(db: Db, id: number): RunRow | undefined {
	return db.prepare("SELECT * FROM runs WHERE id = ?").get(id) as RunRow | undefined;
}

export function getLiveRun(db: Db): RunRow | undefined {
	return db
		.prepare(`SELECT * FROM runs WHERE status IN ('scoping','active','needs_attention') ORDER BY id DESC LIMIT 1`)
		.get() as RunRow | undefined;
}

export function requireLiveRun(db: Db): RunRow {
	return getLiveRun(db) ?? fail("there is no live security review run; start one with /security-review");
}

export function isLive(run: RunRow | undefined): boolean {
	return !!run && LIVE_STATUSES.includes(run.status);
}

// ── pause (docs/DESIGN.md §31) ────────────────────────────────────

/** A live run that is paused: nothing runs until /security-review resume. It stays the directory's live run. */
export function isPaused(run: RunRow | undefined): boolean {
	return !!run && isLive(run) && !!run.paused_at;
}

/** The status shown to people: "paused" while paused, else the stored status. */
export function shownStatus(run: RunRow): string {
	return isPaused(run) ? "paused" : run.status;
}

/** Milliseconds the run has been working: its whole time less the time spent paused. */
export function workingMs(run: RunRow, now = Date.now()): number {
	const end = run.ended_at ? Date.parse(run.ended_at) : run.paused_at ? Date.parse(run.paused_at) : now;
	return Math.max(0, end - Date.parse(run.created_at) - (run.paused_ms ?? 0));
}

/** Mark the run paused (once). The intents of its workers are held by the caller. */
export function setRunPaused(db: Db, runId: number, actor: string, reason: string): boolean {
	return transaction(db, () => {
		const r = db.prepare("UPDATE runs SET paused_at = ? WHERE id = ? AND paused_at IS NULL").run(nowIso(), runId);
		if (!Number(r.changes)) return false;
		addEvent(db, runId, "run_status", actor, `run paused: ${reason}`);
		return true;
	});
}

/** End a pause; the paused time is added to paused_ms. Returns false when the run was not paused. */
export function setRunResumed(db: Db, runId: number, actor: string, reason: string): boolean {
	return transaction(db, () => {
		const run = getRun(db, runId);
		if (!run?.paused_at) return false;
		const paused = Math.max(0, Date.now() - Date.parse(run.paused_at));
		db.prepare("UPDATE runs SET paused_at = NULL, paused_ms = COALESCE(paused_ms, 0) + ? WHERE id = ?").run(paused, runId);
		addEvent(db, runId, "run_status", actor, `run resumed: ${reason}`);
		return true;
	});
}

// ── continuing an ended run (docs/DESIGN.md §32) ─────────────────

export interface Continuation {
	id: number;
	run_id: number;
	at: string;
	message: string;
	previous_status: RunStatus;
	previous_ended_at: string | null;
	previous_end_reason: string | null;
	gap_ms: number;
	confirmed_at: string | null;
	cancelled_at: string | null;
	goal_ids: number[];
}

function toContinuation(r: Row | undefined): Continuation | undefined {
	return r ? ({ ...r, goal_ids: JSON.parse(String(r.goal_ids ?? "[]")) } as Continuation) : undefined;
}

/** The times the run was reopened, oldest first; cancelled ones are left out unless asked for. */
export function listContinuations(db: Db, runId: number, opts: { cancelled?: boolean } = {}): Continuation[] {
	return (db.prepare(`SELECT * FROM run_continuations WHERE run_id = ? ${opts.cancelled ? "" : "AND cancelled_at IS NULL"} ORDER BY id`).all(runId) as Row[]).map(
		(r) => toContinuation(r)!,
	);
}

/**
 * The reopening still waiting for the user to confirm what the instruction adds (security_define_run), when
 * the run had a confirmed scope before. Until then the run can go back to how it ended.
 */
export function pendingContinuation(db: Db, runId: number): Continuation | undefined {
	return toContinuation(
		db.prepare("SELECT * FROM run_continuations WHERE run_id = ? AND confirmed_at IS NULL AND cancelled_at IS NULL ORDER BY id DESC LIMIT 1").get(runId) as Row | undefined,
	);
}

/** The ended run /security-review continue reopens by default: the one that ended last. */
export function latestEndedRun(db: Db): RunRow | undefined {
	return db.prepare("SELECT * FROM runs WHERE status IN ('completed','aborted') ORDER BY COALESCE(ended_at, created_at) DESC, id DESC LIMIT 1").get() as RunRow | undefined;
}

/**
 * Reopen an ended run. With an instruction (always for a completed run) it goes back to scoping, where
 * the planner has the user confirm what the instruction adds; a stopped run without one goes straight
 * back to active, toward the goals still open. The time it stood ended is not counted.
 */
export function continueRun(db: Db, runId: number, input: { message: string; sessionId?: string }): { status: RunStatus; continuation: Continuation } {
	return transaction(db, () => {
		const live = getLiveRun(db);
		if (live) fail(`run #${live.id} is still ${live.status}`);
		const run = getRun(db, runId) ?? fail(`run #${runId} not found`);
		if (run.status !== "completed" && run.status !== "aborted") fail(`run #${runId} is ${run.status}, not ended`);
		const message = input.message.trim();
		if (run.status === "completed" && !message) fail(`run #${runId} is completed: tell what to do next, as in /security-review continue <message>`);
		const status: RunStatus = message || !run.scope_confirmed_at ? "scoping" : "active";
		const now = nowIso();
		const gap = run.ended_at ? Math.max(0, Date.parse(now) - Date.parse(run.ended_at)) : 0;
		db.prepare(
			`UPDATE runs SET status = ?, ended_at = NULL, end_reason = NULL, pending_confirmation = NULL, paused_at = NULL,
         paused_ms = COALESCE(paused_ms, 0) + ?, front_session_id = COALESCE(?, front_session_id) WHERE id = ?`,
		).run(status, gap, input.sessionId ?? null, runId);
		const r = db
			.prepare(
				`INSERT INTO run_continuations(run_id, at, message, previous_status, previous_ended_at, previous_end_reason, gap_ms, confirmed_at)
         VALUES (?,?,?,?,?,?,?,?)`,
			)
			.run(runId, now, message, run.status, run.ended_at, run.end_reason, gap, status === "active" ? now : null);
		addEvent(db, runId, "run_status", "user", `run continued: by the user${message ? ", with a message" : ""}`);
		return { status, continuation: toContinuation(db.prepare("SELECT * FROM run_continuations WHERE id = ?").get(Number(r.lastInsertRowid)) as Row)! };
	});
}

/**
 * The stretches of the run's time that are not run time, oldest first: pauses that ended (§31) and the
 * time between an end and a continuation (§32). A pause still in progress is the run's paused_at.
 */
export function uncountedSpans(db: Db, runId: number): Array<[string, string]> {
	const spans: Array<[string, string]> = [];
	let pausedAt: string | undefined;
	for (const e of db.prepare("SELECT at, summary FROM run_events WHERE run_id = ? AND kind = 'run_status' ORDER BY id").all(runId) as Array<{ at: string; summary: string }>) {
		if (e.summary.startsWith("run paused:")) pausedAt ??= e.at;
		else if (pausedAt && /^run (resumed|completed|aborted)/.test(e.summary)) {
			spans.push([pausedAt, e.at]);
			pausedAt = undefined;
		}
	}
	for (const c of listContinuations(db, runId)) if (c.previous_ended_at) spans.push([c.previous_ended_at, c.at]);
	return spans.sort((a, b) => a[0].localeCompare(b[0]));
}

/** Stopped before the user confirmed what the instruction adds: the run goes back to how it ended. */
export function cancelContinuation(db: Db, runId: number): Continuation {
	return transaction(db, () => {
		const c = pendingContinuation(db, runId) ?? fail(`run #${runId} has no continuation waiting for confirmation`);
		const run = getRun(db, runId)!;
		const extra = run.paused_at ? Math.max(0, Date.now() - Date.parse(run.paused_at)) : 0;
		db.prepare(
			"UPDATE runs SET status = ?, ended_at = ?, end_reason = ?, pending_confirmation = NULL, paused_at = NULL, paused_ms = MAX(0, COALESCE(paused_ms, 0) + ? - ?) WHERE id = ?",
		).run(c.previous_status, c.previous_ended_at, c.previous_end_reason, extra, c.gap_ms, runId);
		db.prepare("UPDATE run_continuations SET cancelled_at = ? WHERE id = ?").run(nowIso(), c.id);
		addEvent(db, runId, "run_status", "user", `run continuation cancelled: back to ${c.previous_status}`);
		return c;
	});
}

/**
 * How a held intent continues: "session" when its worker was interrupted and its session can be
 * revived, "restart" when the worker is gone (stopped) and a new worker takes the intent over.
 */
export type HoldMode = "session" | "restart";

export interface IntentHold {
	mode: HoldMode;
	at: string;
	/** The worker run that was stopped, if any. */
	run_id: string | null;
	previous_state: string;
	/** What the stopped worker's end looked like, when it had ended (an earlier stop). */
	previous_completion?: unknown;
	/** Set by resume: the intent may start again. */
	released?: boolean;
	/** Why the worker ended, when the model API failed for it and the run paused for that (docs/DESIGN.md §35). */
	failure?: unknown;
}

/**
 * How the reason of a pause begins when the model API failed (docs/DESIGN.md §35). The reason is the
 * text of the run's "run paused: …" event; what reads the record tells this pause from the user's by it.
 */
export const MODEL_API_PAUSE = "the model API failed";

/** Why the run is paused: the reason of its latest pause, and whether the model API's failure caused it. Undefined when it is not paused. */
export function pauseReason(db: Db, runId: number): { reason: string; failure: boolean; at: string } | undefined {
	const run = getRun(db, runId);
	if (!isPaused(run)) return undefined;
	const e = db.prepare("SELECT at, summary FROM run_events WHERE run_id = ? AND kind = 'run_status' AND summary LIKE 'run paused:%' ORDER BY id DESC LIMIT 1").get(runId) as
		| { at: string; summary: string }
		| undefined;
	const reason = e ? e.summary.slice("run paused:".length).trim() : "";
	return { reason, failure: reason.startsWith(MODEL_API_PAUSE), at: e?.at ?? run!.paused_at! };
}

/**
 * Hold an intent whose worker stopped because the run is being paused: it waits, queued, until resume.
 * Not a failure; the planner is not woken for it. Its open calls are closed.
 */
export function holdIntent(db: Db, intentId: number, mode: HoldMode, note: string, failure?: unknown): boolean {
	return transaction(db, () => {
		const node = getNodeRow(db, intentId) ?? fail(`intent #${intentId} not found`);
		if (node.state !== "running" && node.state !== "failed") return false;
		const hold: IntentHold = {
			mode,
			at: nowIso(),
			run_id: typeof node.body.subagent?.runId === "string" ? node.body.subagent.runId : null,
			previous_state: node.state,
			...(node.body.completion ? { previous_completion: node.body.completion } : {}),
			...(failure !== undefined ? { failure } : {}),
		};
		updateNode(db, intentId, { state: "queued", body: { hold, completion: null, outcome: null, attention: null, ended_at: null } });
		addEvent(db, node.run_id, "intent_state", "system", `${nodeLabel(node)} paused: ${note}`, intentId);
		closeOpenActivity(db, node.run_id, intentId);
		return true;
	});
}

/** Change how a held intent continues (its interrupt failed and the worker had to be stopped). */
export function setHoldMode(db: Db, intentId: number, mode: HoldMode): void {
	const node = getNodeRow(db, intentId);
	if (node?.body.hold) updateNode(db, intentId, { body: { hold: { ...node.body.hold, mode } } });
}

export function heldIntents(db: Db, runId: number): NodeRow[] {
	return (db
		.prepare("SELECT * FROM nodes WHERE run_id = ? AND kind = 'intent' AND state = 'queued' AND json_extract(body, '$.hold') IS NOT NULL ORDER BY id")
		.all(runId) as Row[]).map((r) => toNode(r)!);
}

/** Let the held intents start again; they start before other queued intents. */
export function releaseHeld(db: Db, runId: number): NodeRow[] {
	return transaction(db, () => {
		const held = heldIntents(db, runId);
		for (const n of held) updateNode(db, n.id, { body: { hold: { ...n.body.hold, released: true } } });
		return held.map((n) => getNodeRow(db, n.id)!);
	});
}

/**
 * Intents a stop outside opencode-security left behind (a worker session ended from outside): failed
 * because their worker was stopped, not because of the work, and not followed up by the planner.
 */
export function strandedIntents(db: Db, runId: number): NodeRow[] {
	return listIntents(db, runId, ["failed"]).filter((i) => {
		const c = i.body.completion ?? {};
		const stopped = c.state === "stopped" || c.state === "paused" || c.stopped === true;
		return stopped && !i.body.cancel && derivedIntents(db, i.id).length === 0;
	});
}

/** A held intent starts again: in its revived session or with a new worker. Its earlier worker stays in the history. */
export function continueHeldIntent(db: Db, intentId: number, worker: WorkerSession, how: HoldMode): void {
	transaction(db, () => {
		const node = getNodeRow(db, intentId) ?? fail(`intent #${intentId} not found`);
		const hold = (node.body.hold ?? {}) as Partial<IntentHold>;
		const history = Array.isArray(node.body.resumes) ? node.body.resumes : [];
		history.push({
			at: nowIso(),
			message: how === "session" ? "continued after a pause" : "started again after a pause",
			previous_state: "paused",
			previous_run_id: hold.run_id ?? null,
			previous_outcome: null,
			previous_completion: hold.previous_completion ?? null,
		});
		updateNode(db, intentId, { state: "running", body: { subagent: worker, resumes: history, hold: null } });
		addEvent(db, node.run_id, "intent_state", "system", `${nodeLabel(node)} ${how === "session" ? "continued: in its worker's session" : "started again: by a new worker, from what was recorded"}`, intentId);
	});
}

// ── run language (docs/DESIGN.md §25) ─────────────────────────────

export interface RunLanguage {
	/** English name of the language ("Korean", "Japanese"). */
	name: string;
	/** Set by the outputLanguage setting: security_define_run does not change it. */
	fixed: boolean;
}

/** The language the run's records and reports are written in; undefined for runs made before languages were stored. */
export function getRunLanguage(db: Db, runId: number): RunLanguage | undefined {
	const row = db.prepare("SELECT value FROM meta WHERE key = ?").get(`run_language:${runId}`) as { value: string } | undefined;
	if (!row) return undefined;
	try {
		const v = JSON.parse(row.value) as RunLanguage;
		return typeof v?.name === "string" ? { name: v.name, fixed: !!v.fixed } : undefined;
	} catch {
		return undefined;
	}
}

export function setRunLanguage(db: Db, runId: number, language: RunLanguage): void {
	db.prepare("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(`run_language:${runId}`, JSON.stringify(language));
}

/**
 * The opencode-security.json values a run last took (autoMode, sandbox, outputLanguage). On resume or
 * continue a setting the file changed since then is applied to the run; one the user changed for the
 * run alone (/security-review auto on|off) is kept while the file does not change.
 */
export interface RunSettings {
	autoMode: boolean;
	sandbox: boolean;
	outputLanguage: string;
}

export function getRunSettings(db: Db, runId: number): RunSettings | undefined {
	const row = db.prepare("SELECT value FROM meta WHERE key = ?").get(`run_settings:${runId}`) as { value: string } | undefined;
	if (!row) return undefined;
	try {
		const v = JSON.parse(row.value) as RunSettings;
		return typeof v?.autoMode === "boolean" && typeof v.sandbox === "boolean" && typeof v.outputLanguage === "string" ? v : undefined;
	} catch {
		return undefined;
	}
}

export function setRunSettings(db: Db, runId: number, settings: RunSettings): void {
	db.prepare("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(`run_settings:${runId}`, JSON.stringify(settings));
}

/** Switch the run's auto mode (docs/DESIGN.md §36). Returns false when it was already so. */
export function setRunAuto(db: Db, runId: number, on: boolean, actor = "user"): boolean {
	return transaction(db, () => {
		const r = db.prepare("UPDATE runs SET auto_mode = ? WHERE id = ? AND auto_mode <> ?").run(on ? 1 : 0, runId, on ? 1 : 0);
		if (!Number(r.changes)) return false;
		addEvent(db, runId, "auto_mode", actor, `auto mode ${on ? "on" : "off"}`);
		return true;
	});
}

export function createRun(db: Db, input: { request: string; sessionId?: string; language?: RunLanguage; auto?: boolean }): RunRow {
	return transaction(db, () => {
		const live = getLiveRun(db);
		if (live) fail(`run #${live.id} is still ${live.status}; stop or resume it first`);
		const r = db
			.prepare("INSERT INTO runs(id, request, status, front_session_id, created_at) VALUES (?, ?, 'scoping', ?, ?)")
			.run(nextId(db, "runs"), input.request.trim(), input.sessionId ?? null, nowIso());
		const id = Number(r.lastInsertRowid);
		if (input.language) setRunLanguage(db, id, input.language);
		addEvent(db, id, "run_status", "user", `run started: ${input.request}`);
		if (input.auto) setRunAuto(db, id, true, "system");
		return getRun(db, id)!;
	});
}

export function setRunStatus(db: Db, runId: number, status: RunStatus, actor: string, reason?: string): void {
	transaction(db, () => {
		const ended = status === "completed" || status === "aborted";
		// A run that ends while paused: the pause ends with it, and its time stays uncounted.
		if (ended) {
			const paused = (db.prepare("SELECT paused_at FROM runs WHERE id = ?").get(runId) as { paused_at?: string | null } | undefined)?.paused_at;
			if (paused) db.prepare("UPDATE runs SET paused_at = NULL, paused_ms = COALESCE(paused_ms, 0) + ? WHERE id = ?").run(Math.max(0, Date.now() - Date.parse(paused)), runId);
		}
		db.prepare("UPDATE runs SET status = ?, ended_at = CASE WHEN ? THEN ? ELSE ended_at END, end_reason = COALESCE(?, end_reason) WHERE id = ?").run(
			status,
			ended ? 1 : 0,
			nowIso(),
			reason ?? null,
			runId,
		);
		addEvent(db, runId, "run_status", actor, `run ${status}${reason ? `: ${reason}` : ""}`);
	});
}

export function setRunSession(db: Db, runId: number, sessionId: string): void {
	db.prepare("UPDATE runs SET front_session_id = ? WHERE id = ?").run(sessionId, runId);
}

export function setReportPath(db: Db, runId: number, path: string): void {
	db.prepare("UPDATE runs SET report_path = ? WHERE id = ?").run(path, runId);
}

/** Recorded by the plugin from a security_ask_user result; security_define_run consumes it. */
export function setPendingConfirmation(db: Db, runId: number, confirmation: Confirmation): void {
	transaction(db, () => {
		db.prepare("UPDATE runs SET pending_confirmation = ? WHERE id = ?").run(JSON.stringify(confirmation), runId);
		addEvent(db, runId, "user_confirmation", "user", "user answered a scoping question");
	});
}

export interface RunSummary {
	id: number;
	request: string;
	status: RunStatus;
	created_at: string;
	ended_at: string | null;
	targets: string[];
	goals: { total: number; met: number; abandoned: number };
	findings: Record<Severity, number>;
	report_path: string | null;
}

export function summarizeRun(db: Db, run: RunRow): RunSummary {
	const scope = getScope(db, run.id);
	const goals = db
		.prepare("SELECT state, COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'goal' GROUP BY state")
		.all(run.id) as Array<{ state: string; c: number }>;
	const count = (s: string) => goals.find((g) => g.state === s)?.c ?? 0;
	return {
		id: run.id,
		request: run.request,
		status: run.status,
		created_at: run.created_at,
		ended_at: run.ended_at,
		targets: scope?.targets.map((t) => `${t.kind} ${t.locator}`) ?? [],
		goals: { total: goals.reduce((a, g) => a + g.c, 0), met: count("met"), abandoned: count("abandoned") },
		findings: severityCounts(db, run.id),
		report_path: run.report_path,
	};
}

export function listRuns(db: Db, opts: { limit?: number; q?: string } = {}): RunSummary[] {
	const limit = clampLimit(opts.limit, 10, 50);
	const rows = (
		opts.q
			? db.prepare("SELECT * FROM runs WHERE request LIKE ? ORDER BY id DESC LIMIT ?").all(`%${opts.q}%`, limit)
			: db.prepare("SELECT * FROM runs ORDER BY id DESC LIMIT ?").all(limit)
	) as unknown as RunRow[];
	return rows.map((r) => summarizeRun(db, r));
}

export function severityCounts(db: Db, runId: number): Record<Severity, number> {
	const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
	const rows = db
		.prepare(
			`SELECT fa.severity s, COUNT(*) c FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id
       WHERE n.run_id = ? AND n.kind = 'finding' AND n.state = 'reported' GROUP BY fa.severity`,
		)
		.all(runId) as Array<{ s: Severity; c: number }>;
	for (const r of rows) out[r.s] = r.c;
	return out;
}

function clampLimit(value: number | undefined, fallback: number, max: number): number {
	const n = Number(value ?? fallback);
	return Number.isFinite(n) ? Math.max(1, Math.min(max, Math.floor(n))) : fallback;
}

// ── scope, goals, plan ──────────────────────────────────────────

export function getScope(db: Db, runId: number): Scope | undefined {
	const row = db.prepare("SELECT * FROM run_scopes WHERE run_id = ?").get(runId) as Row | undefined;
	if (!row) return undefined;
	return {
		targets: parseJson(row.targets, []),
		modes: parseJson(row.modes, []),
		in_scope: parseJson(row.in_scope, []),
		out_of_scope: parseJson(row.out_of_scope, []),
		assumptions: parseJson(row.assumptions, []),
		confirmation: parseJson(row.confirmation, {} as Confirmation),
	};
}

export interface GoalInput {
	text: string;
	success_criteria: string;
}

export function defineRun(
	db: Db,
	runId: number,
	input: { scope?: ScopeInput; goals: GoalInput[]; plan_steps?: PlanStepInput[]; language?: string },
): { goal_ids: number[]; language?: string } {
	return transaction(db, () => {
		const run = getRun(db, runId);
		if (!isLive(run)) fail(`run #${runId} is not live`);
		if (!run!.pending_confirmation)
			fail(
				"security_define_run requires the user's confirmation of the scope and goals. Present the draft with security_ask_user first; opencode-security records the answer automatically.",
			);
		if (!db.prepare("SELECT 1 FROM run_policies WHERE run_id = ? LIMIT 1").get(runId))
			fail(
				"security_define_run requires an approved network policy (rules of engagement). Call security_request_policy_approval with the drafted rules first; opencode-security shows them to the user and records the approval.",
			);
		// A reopened run keeps its scope and goals: security_define_run adds what the user confirmed (§32).
		const continuation = run!.scope_confirmed_at ? pendingContinuation(db, runId) : undefined;
		if (continuation) return defineContinuation(db, runId, continuation, input);
		const dispatched = db
			.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'intent' AND state <> 'open'")
			.get(runId) as { c: number };
		if (dispatched.c > 0) fail("the scope can no longer be redefined because intents have already been dispatched");
		const scope = input.scope ?? fail("scope is required");
		if (!Array.isArray(scope.targets) || scope.targets.length === 0) fail("scope.targets must list at least one target");
		for (const t of scope.targets) {
			nonEmpty(t.kind, "scope.targets[].kind");
			nonEmpty(t.locator, "scope.targets[].locator");
		}
		if (!Array.isArray(scope.modes) || scope.modes.length === 0) fail("scope.modes must list at least one assessment mode");
		const goals = input.goals ?? [];
		if (goals.length < 1 || goals.length > 8) fail("define 1 to 8 goals");
		// The planner names the language the user writes in; a language fixed by the setting stays.
		const stored = getRunLanguage(db, runId);
		const declared = languageName(input.language);
		if (input.language !== undefined && !declared) fail(`language must be the English name of a language, such as "Korean" or "Japanese" (got "${String(input.language).slice(0, 40)}")`);
		if (declared && !stored?.fixed) setRunLanguage(db, runId, { name: declared, fixed: false });

		db.prepare(
			`INSERT INTO run_scopes(run_id, targets, modes, in_scope, out_of_scope, assumptions, confirmation)
       VALUES (?,?,?,?,?,?,?)
       ON CONFLICT(run_id) DO UPDATE SET targets = excluded.targets, modes = excluded.modes, in_scope = excluded.in_scope,
         out_of_scope = excluded.out_of_scope, assumptions = excluded.assumptions, confirmation = excluded.confirmation`,
		).run(
			runId,
			JSON.stringify(scope.targets),
			JSON.stringify(scope.modes),
			JSON.stringify(scope.in_scope ?? []),
			JSON.stringify(scope.out_of_scope ?? []),
			JSON.stringify(scope.assumptions ?? []),
			run!.pending_confirmation,
		);
		db.prepare("DELETE FROM nodes WHERE run_id = ? AND kind = 'goal'").run(runId);
		const ids = goals.map((g) =>
			insertNode(db, runId, "goal", "open", nonEmpty(g.text, "goals[].text"), { success_criteria: nonEmpty(g.success_criteria, "goals[].success_criteria") }, "planner"),
		);
		if (input.plan_steps) replacePlan(db, runId, input.plan_steps);
		db.prepare("UPDATE runs SET status = 'active', scope_confirmed_at = ? WHERE id = ?").run(nowIso(), runId);
		// A stopped run reopened before it was scoped: scoping it confirms the reopening (§32).
		db.prepare("UPDATE run_continuations SET confirmed_at = ?, goal_ids = ? WHERE run_id = ? AND confirmed_at IS NULL AND cancelled_at IS NULL").run(nowIso(), JSON.stringify(ids), runId);
		addEvent(db, runId, "scope_defined", "planner", `scope confirmed: ${scope.targets.length} target(s), ${ids.length} goal(s)`);
		const language = getRunLanguage(db, runId)?.name;
		return { goal_ids: ids, ...(language ? { language } : {}) };
	});
}

function validateScope(scope: ScopeInput): void {
	if (!Array.isArray(scope.targets) || scope.targets.length === 0) fail("scope.targets must list at least one target");
	for (const t of scope.targets) {
		nonEmpty(t.kind, "scope.targets[].kind");
		nonEmpty(t.locator, "scope.targets[].locator");
	}
	if (!Array.isArray(scope.modes) || scope.modes.length === 0) fail("scope.modes must list at least one assessment mode");
}

/** security_define_run in a reopened run: the goals are added, the scope changes only when given, the plan grows. */
function defineContinuation(
	db: Db,
	runId: number,
	c: Continuation,
	input: { scope?: ScopeInput; goals: GoalInput[]; plan_steps?: PlanStepInput[] },
): { goal_ids: number[]; language?: string } {
	const run = getRun(db, runId)!;
	const goals = input.goals ?? [];
	if (goals.length > 8) fail("add at most 8 goals");
	if (!goals.length && countOpenGoals(db, runId) === 0)
		fail("every goal of this run is resolved: add at least one goal for what the user asked when continuing the run");
	if (input.scope) {
		validateScope(input.scope);
		db.prepare(
			"UPDATE run_scopes SET targets = ?, modes = ?, in_scope = ?, out_of_scope = ?, assumptions = ?, confirmation = ? WHERE run_id = ?",
		).run(
			JSON.stringify(input.scope.targets),
			JSON.stringify(input.scope.modes),
			JSON.stringify(input.scope.in_scope ?? []),
			JSON.stringify(input.scope.out_of_scope ?? []),
			JSON.stringify(input.scope.assumptions ?? []),
			run.pending_confirmation,
			runId,
		);
	}
	const ids = goals.map((g) =>
		insertNode(db, runId, "goal", "open", nonEmpty(g.text, "goals[].text"), { success_criteria: nonEmpty(g.success_criteria, "goals[].success_criteria") }, "planner"),
	);
	if (input.plan_steps?.length) {
		const base = (db.prepare("SELECT COALESCE(MAX(ord), 0) m FROM plan_steps WHERE run_id = ?").get(runId) as { m: number }).m;
		input.plan_steps.forEach((s, i) => {
			const status = s.status ?? "pending";
			if (!["pending", "in_progress", "done", "dropped"].includes(status)) fail(`invalid plan step status: ${status}`);
			db.prepare("INSERT INTO plan_steps(run_id, ord, text, status, intent_ids, updated_at) VALUES (?,?,?,?,?,?)").run(
				runId,
				base + i + 1,
				nonEmpty(s.text, "plan_steps[].text"),
				status,
				JSON.stringify(s.intent_ids ?? []),
				nowIso(),
			);
		});
	}
	db.prepare("UPDATE run_continuations SET confirmed_at = ?, goal_ids = ? WHERE id = ?").run(nowIso(), JSON.stringify(ids), c.id);
	db.prepare("UPDATE runs SET status = 'active', pending_confirmation = NULL WHERE id = ?").run(runId);
	addEvent(db, runId, "scope_defined", "planner", `run continued: ${ids.length === 1 ? "1 goal" : `${ids.length} goals`} added${input.scope ? ", scope changed" : ""}`);
	const language = getRunLanguage(db, runId)?.name;
	return { goal_ids: ids, ...(language ? { language } : {}) };
}

export function listGoals(db: Db, runId: number): NodeRow[] {
	return (db.prepare("SELECT * FROM nodes WHERE run_id = ? AND kind = 'goal' ORDER BY id").all(runId) as Row[]).map((r) => toNode(r)!);
}

export function countOpenGoals(db: Db, runId: number): number {
	return (db.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'goal' AND state = 'open'").get(runId) as { c: number }).c;
}

export function proveGoal(db: Db, runId: number, goalId: number, evidenceIds: number[], reason: string): { open_goals: number } {
	return transaction(db, () => {
		const goal = requireNode(db, runId, goalId, ["goal"], "goal");
		if (goal.state !== "open") fail(`${nodeLabel(goal)} is already ${goal.state}`);
		const ids = unique(evidenceIds ?? []);
		if (ids.length === 0) fail("security_prove_goal needs at least one evidence id (a fact or finding)");
		for (const id of ids) {
			const node = requireNode(
				db,
				runId,
				id,
				["fact", "finding"],
				"evidence",
				(n) =>
					`evidence ${nodeLabel(n, runId)} belongs to run #${n.run_id}; records of other runs cannot prove this run's goals. Re-check it in this run: add an intent with "${nodeLabel(n, runId)}" in parent_ids, then prove the goal with the facts or findings that intent records.`,
			);
			if (node.state === "dismissed") fail(`evidence ${nodeLabel(node)} is dismissed`);
			const disputed = openDisputes(node);
			if (disputed.length) fail(`evidence ${nodeLabel(node)} is disputed by ${labelsOf(db, disputed.map((d) => d.fact_id)).join(", ")}; settle that with security_judge_record first`);
			addEdge(db, runId, id, "proves", goalId);
		}
		updateNode(db, goalId, { state: "met", body: { resolution: { reason: nonEmpty(reason, "reason"), evidence_ids: ids, decided_at: nowIso() } } });
		addEvent(db, runId, "goal_state", "planner", `${nodeLabel(goal)} met`, goalId);
		return { open_goals: countOpenGoals(db, runId) };
	});
}

export function abandonGoal(db: Db, runId: number, goalId: number, reason: string): { open_goals: number } {
	return transaction(db, () => {
		const goal = requireNode(db, runId, goalId, ["goal"], "goal");
		if (goal.state !== "open") fail(`${nodeLabel(goal)} is already ${goal.state}`);
		updateNode(db, goalId, { state: "abandoned", body: { resolution: { reason: nonEmpty(reason, "reason"), evidence_ids: [], decided_at: nowIso() } } });
		addEvent(db, runId, "goal_state", "planner", `${nodeLabel(goal)} abandoned: ${reason}`, goalId);
		return { open_goals: countOpenGoals(db, runId) };
	});
}

function replacePlan(db: Db, runId: number, steps: PlanStepInput[]): void {
	db.prepare("DELETE FROM plan_steps WHERE run_id = ?").run(runId);
	steps.forEach((s, i) => {
		const status = s.status ?? "pending";
		if (!["pending", "in_progress", "done", "dropped"].includes(status)) fail(`invalid plan step status: ${status}`);
		db.prepare("INSERT INTO plan_steps(run_id, ord, text, status, intent_ids, updated_at) VALUES (?,?,?,?,?,?)").run(
			runId,
			i + 1,
			nonEmpty(s.text, "steps[].text"),
			status,
			JSON.stringify(unique(s.intent_ids ?? [])),
			nowIso(),
		);
	});
}

export function updatePlan(db: Db, runId: number, steps: PlanStepInput[]): PlanStep[] {
	return transaction(db, () => {
		if (!Array.isArray(steps)) fail("steps must be an array");
		replacePlan(db, runId, steps);
		addEvent(db, runId, "plan_updated", "planner", `plan updated: ${steps.length} step(s)`);
		return listPlan(db, runId);
	});
}

export function listPlan(db: Db, runId: number): PlanStep[] {
	return (db.prepare("SELECT * FROM plan_steps WHERE run_id = ? ORDER BY ord").all(runId) as Row[]).map((r) => ({
		id: r.id,
		ord: r.ord,
		text: r.text,
		status: r.status,
		intent_ids: parseJson(r.intent_ids, []),
	}));
}

// ── intents ─────────────────────────────────────────────────────

export interface IntentInput {
	title: string;
	objective: string;
	/** Stop condition for the worker: what must be recorded for the intent to be finished. */
	done_when: string;
	rationale?: string;
	method: IntentMethod;
	goal_ids?: number[];
	component_ids?: number[];
	parent_ids?: number[];
	priority?: number;
}

const STOPWORDS = new Set(["the", "and", "are", "for", "with", "without", "from", "into", "not", "any", "all", "can", "via", "that", "this", "its", "has", "have", "was", "were", "allowing", "allows"]);

/** Word set for similarity checks: lower-cased, stopwords removed, plural "s" stripped. */
export function tokens(text: string): Set<string> {
	return new Set(
		text
			.toLowerCase()
			.split(/[^\p{L}\p{N}]+/u)
			.filter((t) => t.length > 2 && !STOPWORDS.has(t))
			.map((t) => (t.length > 4 && t.endsWith("s") && !t.endsWith("ss") ? t.slice(0, -1) : t)),
	);
}

export function similarity(a: Set<string>, b: Set<string>): number {
	if (a.size === 0 || b.size === 0) return 0;
	let inter = 0;
	for (const t of a) if (b.has(t)) inter++;
	return inter / (a.size + b.size - inter);
}

export function addIntents(db: Db, runId: number, intents: IntentInput[]): { ids: number[]; possible_duplicates: Record<string, number[]> } {
	return transaction(db, () => {
		const run = getRun(db, runId);
		if (!run || (run.status !== "active" && run.status !== "needs_attention"))
			fail("intents can be added only after security_define_run has recorded the confirmed scope");
		if (!Array.isArray(intents) || intents.length === 0) fail("intents must contain at least one intent");
		const live = (db
			.prepare("SELECT id, title, body FROM nodes WHERE run_id = ? AND kind = 'intent' AND state IN ('open','queued','running')")
			.all(runId) as Row[]).map((r) => ({ id: r.id as number, toks: tokens(`${r.title} ${parseJson<Row>(r.body, {}).objective ?? ""}`) }));
		const ids: number[] = [];
		const dups: Record<string, number[]> = {};
		intents.forEach((it, index) => {
			const title = nonEmpty(it.title, "intents[].title");
			const objective = nonEmpty(it.objective, "intents[].objective");
			const doneWhen = nonEmpty(it.done_when, `intents[${index}].done_when`);
			if (!(INTENT_METHODS as readonly string[]).includes(it.method)) fail(`intents[${index}].method must be one of ${INTENT_METHODS.join(", ")}`);
			const priority = Math.max(0, Math.min(10, Math.round(Number(it.priority ?? 5))));
			for (const g of unique(it.goal_ids ?? [])) requireNode(db, runId, g, ["goal"], "goal");
			// Parents may come from prior runs: they are leads for the worker, who checks them again (§20).
			for (const p of unique(it.parent_ids ?? [])) {
				const node = getNodeRow(db, p);
				if (!node || (node.run_id !== runId && !getRun(db, node.run_id))) fail("parent: the record does not exist");
				if (!["fact", "finding", "intent"].includes(node!.kind)) fail(`parent ${nodeLabel(node!, runId)} is a ${node!.kind}, expected fact or finding or intent`);
			}
			checkIntentTargets(db, runId, it.component_ids, `intents[${index}]`);
			const toks = tokens(`${title} ${objective}`);
			const similar = live.filter((l) => similarity(toks, l.toks) >= 0.6).map((l) => l.id);
			const id = insertNode(db, runId, "intent", "open", title, { objective, done_when: doneWhen, rationale: it.rationale ?? "", method: it.method, priority }, "planner");
			for (const g of unique(it.goal_ids ?? [])) addEdge(db, runId, id, "serves", g);
			for (const p of unique(it.parent_ids ?? [])) addEdge(db, runId, id, "derived_from", p);
			linkComponents(db, runId, id, it.component_ids, "target");
			addEvent(db, runId, "intent_added", "planner", `${labelOf(db, id)} added: ${title}`, id);
			if (similar.length) dups[String(index)] = similar;
			live.push({ id, toks });
			ids.push(id);
		});
		return { ids, possible_duplicates: dups };
	});
}

export function listIntents(db: Db, runId: number, states?: IntentState[]): NodeRow[] {
	const rows = states?.length
		? db
				.prepare(`SELECT * FROM nodes WHERE run_id = ? AND kind = 'intent' AND state IN (${states.map(() => "?").join(",")}) ORDER BY id`)
				.all(runId, ...states)
		: db.prepare("SELECT * FROM nodes WHERE run_id = ? AND kind = 'intent' ORDER BY id").all(runId);
	return (rows as Row[]).map((r) => toNode(r)!);
}

export function intentCounts(db: Db, runId: number): Record<IntentState, number> {
	const out = { open: 0, queued: 0, running: 0, done: 0, blocked: 0, exhausted: 0, failed: 0, cancelled: 0 } as Record<IntentState, number>;
	for (const r of db.prepare("SELECT state, COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'intent' GROUP BY state").all(runId) as Row[])
		out[r.state as IntentState] = r.c;
	return out;
}

/** Move open intents to the dispatch queue. Already queued/running ids are reported, not errors. */
export function queueIntents(db: Db, runId: number, ids: number[]): { queued: number[]; skipped: Record<string, string> } {
	return transaction(db, () => {
		const run = getRun(db, runId);
		if (!run || (run.status !== "active" && run.status !== "needs_attention")) fail("the run must be active (scope confirmed) to dispatch intents");
		const queued: number[] = [];
		const skipped: Record<string, string> = {};
		for (const id of unique(ids ?? [])) {
			const node = requireNode(db, runId, id, ["intent"], "intent");
			if (node.state !== "open") {
				skipped[String(id)] = `already ${node.state}`;
				continue;
			}
			updateNode(db, id, { state: "queued" });
			addEvent(db, runId, "intent_state", "planner", `${nodeLabel(node)} queued`, id);
			queued.push(id);
		}
		if (run!.status === "needs_attention" && queued.length) {
			db.prepare("UPDATE runs SET status = 'active' WHERE id = ?").run(runId);
			addEvent(db, runId, "run_status", "planner", "run active again");
		}
		return { queued, skipped };
	});
}

/** Take the highest-priority queued intent and mark it running (before the worker is spawned). */
export function claimNextQueued(db: Db, runId: number): NodeRow | undefined {
	return transaction(db, () => {
		const row = db
			.prepare(
				// A held intent waits for resume (docs/DESIGN.md §31); once released it goes first.
			`SELECT * FROM nodes WHERE run_id = ? AND kind = 'intent' AND state = 'queued'
           AND (json_extract(body, '$.hold') IS NULL OR json_extract(body, '$.hold.released') = 1)
         ORDER BY json_extract(body, '$.hold') IS NOT NULL DESC, CAST(json_extract(body, '$.priority') AS INTEGER) DESC, id ASC LIMIT 1`,
			)
			.get(runId) as Row | undefined;
		if (!row) return undefined;
		updateNode(db, row.id, { state: "running", body: { started_at: nowIso() } });
		addEvent(db, runId, "intent_state", "system", `intent #${row.seq} started`, row.id);
		return getNodeRow(db, row.id);
	});
}

/**
 * The opencode session of an intent's worker. It is kept in the intent's body under "subagent" (runId:
 * the session id), the key the review record has always used for it.
 */
export interface WorkerSession {
	runId: string;
	/**
	 * What the worker was launched with (its model and thinking level). A paused worker launched
	 * otherwise is not continued in its session on resume: an opencode session keeps its model.
	 */
	launch?: string;
}

export function setIntentSession(db: Db, intentId: number, worker: WorkerSession): void {
	updateNode(db, intentId, { body: { subagent: worker } });
}

export function finalizeIntent(
	db: Db,
	intentId: number,
	state: IntentState,
	patch: Record<string, unknown>,
	actor: string,
	summary: string,
): void {
	transaction(db, () => {
		const node = getNodeRow(db, intentId) ?? fail(`intent #${intentId} not found`);
		updateNode(db, intentId, { state, body: { ...patch, ended_at: nowIso() } });
		addEvent(db, node.run_id, "intent_state", actor, `${nodeLabel(node)} ${state}: ${summary}`, intentId);
		// Calls the worker left open did not return (docs/DESIGN.md §30).
		closeOpenActivity(db, node.run_id, intentId);
	});
}

export function requestCancel(db: Db, runId: number, intentId: number, reason: string): NodeRow {
	return transaction(db, () => {
		const node = requireNode(db, runId, intentId, ["intent"], "intent");
		if (node.state === "open" || node.state === "queued") {
			updateNode(db, intentId, { state: "cancelled", body: { cancel: { reason, at: nowIso() }, ended_at: nowIso() } });
			addEvent(db, runId, "intent_state", "planner", `${nodeLabel(node)} cancelled: ${reason}`, intentId);
		} else if (node.state === "running") {
			updateNode(db, intentId, { body: { cancel: { reason, at: nowIso() } } });
			addEvent(db, runId, "intent_state", "planner", `${nodeLabel(node)} stop requested: ${reason}`, intentId);
		} else {
			fail(`${nodeLabel(node)} is already ${node.state}`);
		}
		return getNodeRow(db, intentId)!;
	});
}

export const RESUMABLE_STATES: readonly IntentState[] = ["failed", "exhausted"];

/** Check that an intent can be resumed in its retained worker session; returns that session's id. */
export function requireResumable(db: Db, runId: number, intentId: number): { node: NodeRow; sessionId: string } {
	const run = getRun(db, runId);
	if (!isLive(run)) fail("there is no live security review run in this session");
	const node = requireNode(db, runId, intentId, ["intent"], "intent");
	if (!RESUMABLE_STATES.includes(node.state as IntentState))
		fail(`${nodeLabel(node)} is ${node.state}; only ${RESUMABLE_STATES.join(" or ")} intents can be resumed. Create a new intent with parent_ids ["${nodeLabel(node)}"] to continue finished work.`);
	const rid = node.body.subagent?.runId;
	if (typeof rid !== "string") fail(`${nodeLabel(node)} has no retained worker session to resume`);
	return { node, sessionId: rid };
}

/** Record a successful resume: the intent runs again in the revived worker session. */
export function markIntentResumed(db: Db, intentId: number, worker: WorkerSession, message: string): void {
	transaction(db, () => {
		const node = getNodeRow(db, intentId) ?? fail(`intent #${intentId} not found`);
		const history = Array.isArray(node.body.resumes) ? node.body.resumes : [];
		history.push({
			at: nowIso(),
			message: truncate(message, 1000),
			previous_state: node.state,
			previous_run_id: node.body.subagent?.runId ?? null,
			previous_outcome: node.body.outcome ?? null,
			previous_completion: node.body.completion ?? null,
		});
		updateNode(db, intentId, { state: "running", body: { subagent: worker, resumes: history, outcome: null, completion: null, attention: null, ended_at: null } });
		addEvent(db, node.run_id, "intent_state", "planner", `${nodeLabel(node)} resumed: ${message}`, intentId);
	});
}

export interface WorkerAttention {
	reason: string;
	message: string;
	at: string;
	tool?: string;
	tool_seconds?: number;
	idle_seconds?: number;
	path?: string;
}

/** Store the latest attention signal (such as repeated policy refusals) for a running intent. Returns false when it is not running. */
export function recordAttention(db: Db, intentId: number, attention: WorkerAttention): boolean {
	return transaction(db, () => {
		const node = getNodeRow(db, intentId);
		if (!node || node.state !== "running") return false;
		updateNode(db, intentId, { body: { attention } });
		addEvent(db, node.run_id, "intent_attention", "system", `${nodeLabel(node)} needs attention: ${attention.message}`, intentId);
		return true;
	});
}

export function recordSteer(db: Db, intentId: number, message: string, delivery: string): void {
	transaction(db, () => {
		const node = getNodeRow(db, intentId) ?? fail(`intent #${intentId} not found`);
		const steers = Array.isArray(node.body.steers) ? node.body.steers : [];
		steers.push({ at: nowIso(), message: truncate(message, 1000), delivery });
		updateNode(db, intentId, { body: { steers, attention: null } });
		addEvent(db, node.run_id, "intent_steer", "planner", `${nodeLabel(node)} steered (${delivery}): ${message}`, intentId);
	});
}

// ── worker writes ───────────────────────────────────────────────

/** The intent a worker is bound to; writes are refused unless it is running in a live run. */
export function requireWorkerIntent(db: Db, intentId: number): NodeRow {
	const node = getNodeRow(db, intentId);
	if (!node || node.kind !== "intent") fail(`intent #${intentId} not found`);
	if (node!.state !== "running") fail(`${nodeLabel(node!)} is ${node!.state}; records can only be written while it is running`);
	if (!isLive(getRun(db, node!.run_id))) fail(`run #${node!.run_id} is no longer live`);
	return node!;
}

export interface FactInput {
	title: string;
	detail?: string;
	evidence: string;
	confidence: "observed" | "inferred";
	component_ids?: number[];
	artifact_paths?: string[];
	/** Facts or findings this fact shows to be false. */
	contradicts?: number[];
	/** Findings this fact shows to hold. */
	confirms?: number[];
	/** Changes this fact shows a finding needs: proposed to the planner, made at once in the worker's own finding. */
	revises?: Array<FindingChanges & { finding: number }>;
	/** Set by the worker tool when the text was recorded despite language problems (src/mcp/tools.ts). */
	language_issues?: string[];
}

// ── facts about other records: contradiction and confirmation (docs/DESIGN.md §27) ─────────────

export interface Dispute {
	fact_id: number;
	status: "open" | "accepted" | "rejected" | "amended";
	at: string;
	resolved_at?: string;
	reason?: string;
}

export interface Amendment {
	field: "severity" | "verification" | "title" | "category" | "cwe" | "affected_components" | "description" | "impact" | "evidence" | "verification_summary" | "remediation";
	from: string;
	to: string;
	reason: string;
	evidence_ids: number[];
	by: string;
	at: string;
}

/** Contradictions of a record that the planner has not judged yet. */
export function openDisputes(node: NodeRow): Dispute[] {
	return ((node.body.disputes ?? []) as Dispute[]).filter((d) => d.status === "open");
}

function closeDisputes(node: NodeRow, status: Dispute["status"], reason: string): Dispute[] {
	const at = nowIso();
	return ((node.body.disputes ?? []) as Dispute[]).map((d) => (d.status === "open" ? { ...d, status, reason, resolved_at: at } : d));
}

// ── proposed changes of findings (docs/DESIGN.md §27) ─────────────

/** The fields of a finding a later fact may propose to change, and the planner may change with security_judge_record. */
export const REVISABLE_FIELDS = ["title", "severity", "category", "cwe", "affected_component_ids", "description", "impact", "evidence", "verification_summary", "remediation"] as const;
const TEXT_FIELDS = ["title", "description", "impact", "evidence", "verification_summary", "remediation"] as const;

export interface FindingChanges {
	title?: string;
	severity?: Severity;
	category?: string;
	/** null or "" removes the CWE. */
	cwe?: string | null;
	affected_component_ids?: number[];
	description?: string;
	impact?: string;
	evidence?: string;
	verification_summary?: string;
	remediation?: string;
}

/** Changes of a finding that a fact proposes, until the planner decides on them. */
export interface Revision {
	fact_id: number;
	changes: FindingChanges;
	status: "open" | "accepted" | "rejected";
	at: string;
	resolved_at?: string;
	reason?: string;
}

/** Proposed changes of a finding that the planner has not decided on yet. */
export function openRevisions(node: NodeRow): Revision[] {
	return ((node.body.revisions ?? []) as Revision[]).filter((r) => r.status === "open");
}

/** Close the open proposals: those of the accepted facts are accepted, the others rejected. */
function closeRevisions(node: NodeRow, reason: string, accepted: number[] = []): Revision[] {
	const at = nowIso();
	return ((node.body.revisions ?? []) as Revision[]).map((r) => (r.status === "open" ? { ...r, status: accepted.includes(r.fact_id) ? "accepted" : "rejected", reason, resolved_at: at } : r));
}

/** Reported findings of the run with proposed changes not decided yet, oldest first. */
export function listOpenRevisions(db: Db, runId: number): Array<{ target: NodeRow; revisions: Revision[] }> {
	const ids = (db.prepare("SELECT id FROM nodes WHERE run_id = ? AND kind = 'finding' AND state = 'reported' AND json_extract(body, '$.revisions') IS NOT NULL ORDER BY id").all(runId) as Row[]).map((r) => r.id as number);
	return ids
		.map((id) => getNodeRow(db, id)!)
		.map((target) => ({ target, revisions: openRevisions(target) }))
		.filter((r) => r.revisions.length > 0);
}

type FindingValues = Required<Omit<FindingChanges, "cwe">> & { cwe: string | null };

/** A finding's values of the fields a change can touch. */
function findingValues(db: Db, finding: NodeRow): FindingValues {
	const attrs = db.prepare("SELECT severity, category, cwe FROM finding_attrs WHERE node_id = ?").get(finding.id) as Row;
	const components = (db.prepare("SELECT component_id FROM node_components WHERE node_id = ? AND role = 'affected' ORDER BY component_id").all(finding.id) as Row[]).map((r) => r.component_id as number);
	const b = finding.body;
	const str = (v: unknown) => (typeof v === "string" ? v : "");
	return {
		title: finding.title,
		severity: attrs.severity,
		category: attrs.category,
		cwe: attrs.cwe ?? null,
		affected_component_ids: components,
		description: str(b.description),
		impact: str(b.impact),
		evidence: str(b.evidence),
		verification_summary: str(b.verification?.summary),
		remediation: str(b.remediation),
	};
}

/**
 * Check changes of a finding by the rules of security_report_finding. Fields that already hold the value are
 * left out. Returns the changes to make and warnings about the category or CWE.
 */
function checkChanges(db: Db, finding: NodeRow, input: FindingChanges, field: string): { changes: FindingChanges; warnings: string[] } {
	if (!REVISABLE_FIELDS.some((k) => input[k] !== undefined)) fail(`${field} names no change; give at least one of ${REVISABLE_FIELDS.join(", ")}`);
	const now = findingValues(db, finding);
	const out: FindingChanges = {};
	for (const k of TEXT_FIELDS)
		if (input[k] !== undefined) {
			const v = nonEmpty(input[k], `${field}.${k}`);
			if (v !== now[k]) out[k] = v;
		}
	if (input.severity !== undefined) {
		if (!SEVERITIES.includes(input.severity)) fail(`${field}.severity must be one of ${SEVERITIES.join(", ")}`);
		if (input.severity !== now.severity) out.severity = input.severity;
	}
	if (input.category !== undefined) {
		const category = findingCategory(input.category);
		if (category !== now.category) out.category = category;
	}
	if (input.cwe !== undefined) {
		const cwe = findingCwe(input.cwe);
		if (cwe !== now.cwe) out.cwe = cwe;
	}
	if (input.affected_component_ids !== undefined) {
		const ids = unique(input.affected_component_ids).sort((a, b) => a - b);
		if (!ids.length) fail(`${field}.affected_component_ids needs at least one component`);
		for (const c of ids) if (!db.prepare("SELECT 1 FROM components WHERE id = ?").get(c)) fail(`component #${c} does not exist; register it with security_upsert_components first`);
		if (ids.length !== now.affected_component_ids.length || ids.some((c, i) => c !== now.affected_component_ids[i])) out.affected_component_ids = ids;
	}
	const warnings =
		out.category !== undefined || out.cwe !== undefined ? cweWarnings(out.category ?? now.category, out.cwe !== undefined ? out.cwe : now.cwe, out.cwe !== undefined) : [];
	return { changes: out, warnings };
}

/**
 * Make checked changes. Each is kept in amendments with the value before it; the reports show only the
 * values now.
 */
function applyChanges(db: Db, finding: NodeRow, changes: FindingChanges, meta: { reason: string; evidence_ids: number[]; by: string }): Amendment[] {
	const now = findingValues(db, finding);
	const at = nowIso();
	const shown = (v: unknown) => (Array.isArray(v) ? v.join(", ") : v === null || v === undefined ? "none" : String(v));
	const made: Amendment[] = REVISABLE_FIELDS.filter((k) => changes[k] !== undefined).map((k) => ({
		field: k === "affected_component_ids" ? "affected_components" : k,
		from: shown(now[k]),
		to: shown(changes[k]),
		...meta,
		at,
	}));
	if (!made.length) return made;
	if (changes.title !== undefined) db.prepare("UPDATE nodes SET title = ? WHERE id = ?").run(changes.title, finding.id);
	if (changes.severity !== undefined || changes.category !== undefined || changes.cwe !== undefined)
		db.prepare("UPDATE finding_attrs SET severity = ?, category = ?, cwe = ? WHERE node_id = ?").run(
			changes.severity ?? now.severity,
			changes.category ?? now.category,
			changes.cwe !== undefined ? changes.cwe : now.cwe,
			finding.id,
		);
	if (changes.affected_component_ids) {
		db.prepare("DELETE FROM node_components WHERE node_id = ? AND role = 'affected'").run(finding.id);
		linkComponents(db, finding.run_id, finding.id, changes.affected_component_ids, "affected");
	}
	const b = getNodeRow(db, finding.id)!.body;
	updateNode(db, finding.id, {
		body: {
			...(changes.description !== undefined ? { description: changes.description } : {}),
			...(changes.impact !== undefined ? { impact: changes.impact } : {}),
			...(changes.evidence !== undefined ? { evidence: changes.evidence } : {}),
			...(changes.remediation !== undefined ? { remediation: changes.remediation } : {}),
			...(changes.verification_summary !== undefined ? { verification: { ...b.verification, summary: changes.verification_summary } } : {}),
			amendments: [...((b.amendments ?? []) as Amendment[]), ...made],
		},
	});
	const what = made.map((m) => (m.field === "severity" ? `severity ${m.from} -> ${m.to}` : m.field)).join(", ");
	addEvent(db, finding.run_id, "finding_amended", meta.by, `${nodeLabel(finding)} revised (${what}): ${meta.reason}`, finding.id);
	return made;
}

/** The short sentence added to a finding's verification summary when it becomes confirmed, in the run's language. */
function confirmationNote(db: Db, runId: number, evidenceIds: number[]): string {
	if (!evidenceIds.length) return "";
	const refs = labelsOf(db, evidenceIds, runId).join(", ");
	const language = languageName(getRunLanguage(db, runId)?.name);
	if (language === "Korean") return `확인 근거: ${refs}.`;
	const label = language && language !== "English" ? getStoredLabels(db, language)?.["run.confirmedBy"] : undefined;
	return label ? `${label}: ${refs}.` : `Confirmed by ${refs}.`;
}

/** Records of the run with an unjudged contradiction, oldest first. */
export function listOpenDisputes(db: Db, runId: number): Array<{ target: NodeRow; disputes: Dispute[] }> {
	const ids = (db.prepare("SELECT DISTINCT e.dst FROM edges e JOIN nodes n ON n.id = e.dst WHERE n.run_id = ? AND e.rel = 'contradicts' ORDER BY e.dst").all(runId) as Row[]).map((r) => r.dst as number);
	return ids
		.map((id) => getNodeRow(db, id)!)
		.map((target) => ({ target, disputes: openDisputes(target) }))
		.filter((d) => d.disputes.length > 0);
}

/** Met goals of the run that cite the record as evidence, each with the other evidence that still stands. */
export function goalsProvedBy(db: Db, nodeId: number): Array<{ goal: NodeRow; remaining: number[] }> {
	const goals = db.prepare("SELECT n.id FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'proves' AND n.kind = 'goal' AND n.state = 'met' ORDER BY n.id").all(nodeId) as Row[];
	return goals.map((g) => ({
		goal: getNodeRow(db, g.id)!,
		remaining: (db
			.prepare("SELECT n.id FROM edges e JOIN nodes n ON n.id = e.src WHERE e.dst = ? AND e.rel = 'proves' AND e.src <> ? AND n.state IN ('recorded','reported') ORDER BY n.id")
			.all(g.id, nodeId) as Row[]).map((r) => r.id as number),
	}));
}

export interface GoalDecisions {
	keep_goals?: number[];
	reopen_goals?: number[];
}

/**
 * A record that proved goals is about to stop counting. A goal left without evidence is reopened; where
 * other evidence remains the caller must say, per goal, whether it still holds (docs/DESIGN.md §27.4).
 */
function settleGoals(db: Db, runId: number, nodeId: number, decisions: GoalDecisions, why: string): { reopened: number[]; kept: number[] } {
	const keep = new Set(decisions.keep_goals ?? []);
	const reopen = new Set(decisions.reopen_goals ?? []);
	const affected = goalsProvedBy(db, nodeId);
	const undecided = affected.filter((a) => a.remaining.length > 0 && !keep.has(a.goal.id) && !reopen.has(a.goal.id));
	if (undecided.length)
		fail(
			`${labelOf(db, nodeId)} is evidence for ${undecided
				.map((a) => `${nodeLabel(a.goal)} (met; other evidence: ${labelsOf(db, a.remaining).join(", ")})`)
				.join(" and ")}. Decide whether the other evidence still satisfies the success criteria, then call again with each of these goals in keep_goals (still met) or reopen_goals (open again).`,
		);
	const out = { reopened: [] as number[], kept: [] as number[] };
	const at = nowIso();
	for (const { goal, remaining } of affected) {
		const resolution = goal.body.resolution ?? {};
		if (remaining.length > 0 && keep.has(goal.id)) {
			db.prepare("DELETE FROM edges WHERE src = ? AND dst = ? AND rel = 'proves'").run(nodeId, goal.id);
			updateNode(db, goal.id, {
				body: {
					resolution: {
						...resolution,
						evidence_ids: ((resolution.evidence_ids ?? []) as number[]).filter((e) => e !== nodeId),
						revisions: [...((resolution.revisions ?? []) as unknown[]), { at, removed: nodeId, reason: why }],
					},
				},
			});
			addEvent(db, runId, "goal_state", "planner", `${nodeLabel(goal)} stays met without evidence ${labelOf(db, nodeId)}: ${why}`, goal.id);
			out.kept.push(goal.id);
		} else {
			db.prepare("DELETE FROM edges WHERE dst = ? AND rel = 'proves'").run(goal.id);
			updateNode(db, goal.id, { state: "open", body: { resolution: undefined, reopened: [...((goal.body.reopened ?? []) as unknown[]), { at, because: nodeId, reason: why, previous: resolution }] } });
			addEvent(db, runId, "goal_state", "planner", `${nodeLabel(goal)} reopened: its evidence ${labelOf(db, nodeId)} no longer stands`, goal.id);
			out.reopened.push(goal.id);
		}
	}
	return out;
}

/** Intents built on the record, and what those intents recorded: work that may rest on it. */
function builtOn(db: Db, nodeId: number): { intents: Row[]; records: Row[] } {
	const intents = db.prepare("SELECT n.id, n.state, n.title FROM edges e JOIN nodes n ON n.id = e.src WHERE e.dst = ? AND e.rel = 'derived_from' AND n.kind = 'intent' ORDER BY n.id").all(nodeId) as Row[];
	const records = intents.flatMap((i) => db.prepare("SELECT n.id, n.kind, n.state, n.title FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'yields' AND n.state IN ('recorded','reported') ORDER BY n.id").all(i.id) as Row[]);
	return { intents, records };
}

const METHOD_OF_INTENT: Record<string, string> = { source_review: "source_review", behavioral_test: "behavioral_observation", configuration_review: "configuration_review" };

function amend(db: Db, finding: NodeRow, change: { severity?: Severity; verification?: "confirmed" | "likely"; method?: string }, meta: { reason: string; evidence_ids: number[]; by: string }): Amendment[] {
	const attrs = db.prepare("SELECT severity, verification_status, verification_method FROM finding_attrs WHERE node_id = ?").get(finding.id) as Row;
	const at = nowIso();
	const made: Amendment[] = [];
	if (change.severity && change.severity !== attrs.severity) made.push({ field: "severity", from: attrs.severity, to: change.severity, ...meta, at });
	if (change.verification && change.verification !== attrs.verification_status) made.push({ field: "verification", from: attrs.verification_status, to: change.verification, ...meta, at });
	if (!made.length) return made;
	const method = made.some((m) => m.field === "verification" && m.to === "confirmed") && change.method ? change.method : attrs.verification_method;
	db.prepare("UPDATE finding_attrs SET severity = ?, verification_status = ?, verification_method = ? WHERE node_id = ?").run(change.severity ?? attrs.severity, change.verification ?? attrs.verification_status, method, finding.id);
	const fresh = getNodeRow(db, finding.id)!;
	// Confirmed now: the summary, written when it was likely, says by what.
	const note = made.some((m) => m.field === "verification" && m.to === "confirmed") ? confirmationNote(db, finding.run_id, meta.evidence_ids) : "";
	const summary = String(fresh.body.verification?.summary ?? "").trim();
	updateNode(db, finding.id, {
		body: {
			amendments: [...((fresh.body.amendments ?? []) as Amendment[]), ...made],
			...(fresh.body.verification
				? { verification: { ...fresh.body.verification, status: change.verification ?? attrs.verification_status, method, ...(note ? { summary: summary ? `${summary} ${note}` : note } : {}) } }
				: {}),
		},
	});
	for (const m of made) addEvent(db, finding.run_id, "finding_amended", meta.by, `${nodeLabel(finding)} ${m.field} ${m.from} -> ${m.to}: ${meta.reason}`, finding.id);
	return made;
}

/** Applies a new fact's contradicts and confirms. Returns one note per target, for the worker. */
function linkFact(db: Db, intent: NodeRow, factId: number, f: FactInput): string[] {
	const notes: string[] = [];
	const author = `worker:${intent.id}`;
	const contradicts = unique(f.contradicts ?? []);
	const confirms = unique(f.confirms ?? []);
	const both = contradicts.filter((id) => confirms.includes(id));
	if (both.length) fail(`a fact cannot both contradict and confirm ${labelOf(db, both[0]!, intent.run_id)}`);
	const revises = f.revises ?? [];
	const revised = unique(revises.map((r) => r.finding));
	if (revised.length !== revises.length) fail("revises names a finding twice; put all changes of a finding in one entry");
	const clash = revised.find((id) => contradicts.includes(id));
	if (clash !== undefined)
		fail(`a fact cannot both contradict and revise ${labelOf(db, clash, intent.run_id)}: contradicts says the record is false, revises says what to change in a weakness that stands`);
	const target = (id: number, kinds: NodeKind[], field: string): NodeRow => {
		const node = getNodeRow(db, id);
		if (!node || !kinds.includes(node.kind)) fail(`${field} names ${labelOf(db, id, intent.run_id)}, which is not a ${kinds.join(" or ")}`);
		if (node!.state === "duplicate")
			fail(`${nodeLabel(node!, intent.run_id)} is a duplicate of ${labelOf(db, node!.body.triage?.duplicate_of, intent.run_id)}; name that finding in ${field}`);
		return node!;
	};
	for (const id of contradicts) {
		const node = target(id, ["fact", "finding"], "contradicts");
		addEdge(db, intent.run_id, factId, "contradicts", id);
		if (node.run_id !== intent.run_id) {
			notes.push(`${nodeLabel(node, intent.run_id)} belongs to run #${node.run_id}: the contradiction is linked and that run's record is unchanged.`);
			continue;
		}
		if (node.state === "dismissed") {
			notes.push(`${nodeLabel(node)} is already dismissed.`);
			continue;
		}
		if (node.author === author && goalsProvedBy(db, id).length === 0) {
			updateNode(db, id, { state: "dismissed", body: { triage: { state: "dismissed", cause: "retracted", refuted_by: [factId], reason: f.title, at: nowIso() }, disputes: closeDisputes(node, "accepted", "withdrawn by its author") } });
			addEvent(db, intent.run_id, "record_judged", author, `${nodeLabel(node)} withdrawn by its author (${labelOf(db, factId)})`, id);
			notes.push(`${nodeLabel(node)} is your own record: it is withdrawn.`);
			continue;
		}
		updateNode(db, id, { body: { disputes: [...((node.body.disputes ?? []) as Dispute[]), { fact_id: factId, status: "open", at: nowIso() }] } });
		addEvent(db, intent.run_id, "record_disputed", author, `${labelOf(db, factId)} contradicts ${nodeLabel(node)}`, id);
		notes.push(`${nodeLabel(node)} is marked as disputed; the planner decides.`);
	}
	for (const id of confirms) {
		const node = target(id, ["finding"], "confirms");
		addEdge(db, intent.run_id, factId, "confirms", id);
		if (node.run_id !== intent.run_id) {
			notes.push(`${nodeLabel(node, intent.run_id)} belongs to run #${node.run_id}: the confirmation is linked and that run's record is unchanged. Report the weakness in this run with security_report_finding if it is not reported here.`);
			continue;
		}
		if (node.state === "dismissed") {
			notes.push(`${nodeLabel(node)} is dismissed; the planner is told about your fact.`);
			continue;
		}
		const status = (db.prepare("SELECT verification_status s FROM finding_attrs WHERE node_id = ?").get(id) as Row).s;
		if (status === "confirmed") notes.push(`${nodeLabel(node)} was already confirmed; your fact is linked as further evidence.`);
		else if (f.confidence !== "observed") notes.push(`${nodeLabel(node)} stays likely: only an observed fact confirms a finding.`);
		else {
			amend(db, node, { verification: "confirmed", method: METHOD_OF_INTENT[intent.body.method] }, { reason: f.title, evidence_ids: [factId], by: author });
			notes.push(`${nodeLabel(node)} is now confirmed.`);
		}
	}
	for (const r of revises) {
		const node = target(r.finding, ["finding"], "revises");
		if (node.run_id !== intent.run_id) {
			notes.push(`${nodeLabel(node, intent.run_id)} belongs to run #${node.run_id}: that run's record is not changed. Report the weakness in this run with security_report_finding if it is not reported here.`);
			continue;
		}
		if (node.state === "dismissed") {
			notes.push(`${nodeLabel(node)} is dismissed; nothing is changed.`);
			continue;
		}
		const { finding: _finding, ...input } = r;
		const { changes, warnings } = checkChanges(db, node, input, `revises (${nodeLabel(node)})`);
		notes.push(...warnings.map((w) => `${nodeLabel(node)}: ${w}`));
		const fields = REVISABLE_FIELDS.filter((k) => changes[k] !== undefined).join(", ");
		if (!fields) {
			notes.push(`${nodeLabel(node)} already has these values; nothing is proposed.`);
			continue;
		}
		if (node.author === author) {
			applyChanges(db, node, changes, { reason: f.title, evidence_ids: [factId], by: author });
			notes.push(`${nodeLabel(node)} is your own finding: ${fields} changed.`);
			continue;
		}
		updateNode(db, node.id, { body: { revisions: [...((node.body.revisions ?? []) as Revision[]), { fact_id: factId, changes, status: "open", at: nowIso() }] } });
		addEvent(db, intent.run_id, "revision_proposed", author, `${labelOf(db, factId)} proposes to change ${fields} of ${nodeLabel(node)}`, node.id);
		notes.push(`A change of ${fields} of ${nodeLabel(node)} is proposed; the planner decides.`);
	}
	return notes;
}

export interface JudgeInput extends GoalDecisions {
	decision: "refuted" | "upheld" | "amended";
	reason: string;
	evidence_ids?: number[];
	severity?: Severity;
	verification_status?: "confirmed" | "likely";
	/** amended: changes of the finding's other fields. */
	changes?: FindingChanges;
	/** amended: facts whose proposed changes apply (changes overrides single fields). */
	accept?: number[];
}

/** The planner's decision on a record: refuted by evidence, upheld against a contradiction, or amended. */
export function judgeRecord(db: Db, runId: number, nodeId: number, input: JudgeInput): Row {
	return transaction(db, () => {
		const node = requireNode(db, runId, nodeId, ["fact", "finding"], "record", (n) => `${nodeLabel(n, runId)} belongs to run #${n.run_id}; records of other runs are not changed. A fact of this run that names it in contradicts is linked to it.`);
		const reason = nonEmpty(input.reason, "reason");
		const disputes = openDisputes(node);
		const revisions = node.kind === "finding" ? openRevisions(node) : [];
		const evidence = unique([...(input.evidence_ids ?? []), ...disputes.map((d) => d.fact_id)]);
		for (const id of input.evidence_ids ?? []) {
			const e = requireNode(db, runId, id, ["fact", "finding"], "evidence");
			if (id === nodeId) fail("a record cannot be evidence about itself");
			if (e.state === "dismissed") fail(`evidence ${nodeLabel(e)} is dismissed`);
		}
		const active = node.kind === "fact" ? "recorded" : "reported";
		if (node.state === "duplicate") fail(`${nodeLabel(node)} is a duplicate of ${labelOf(db, node.body.triage?.duplicate_of)}; judge that finding`);
		if (input.decision === "refuted") {
			if (node.state === "dismissed") fail(`${nodeLabel(node)} is already dismissed`);
			if (!evidence.length) fail("refuted needs evidence: a fact that names this record in contradicts, or evidence_ids of facts or findings that disprove it");
			const goals = settleGoals(db, runId, nodeId, input, `${nodeLabel(node)} was refuted`);
			updateNode(db, nodeId, {
				state: "dismissed",
				body: {
					triage: { state: "dismissed", cause: "refuted", refuted_by: evidence, reason, at: nowIso() },
					disputes: closeDisputes(node, "accepted", reason),
					...(revisions.length ? { revisions: closeRevisions(node, reason) } : {}),
				},
			});
			db.prepare("DELETE FROM edges WHERE src = ? AND rel = 'proves'").run(nodeId);
			addEvent(db, runId, "record_judged", "planner", `${nodeLabel(node)} refuted by ${labelsOf(db, evidence).join(", ")}: ${reason}`, nodeId);
			const built = builtOn(db, nodeId);
			return {
				id: nodeId,
				state: "dismissed",
				...(goals.reopened.length ? { goals_reopened: goals.reopened } : {}),
				...(goals.kept.length ? { goals_kept: goals.kept } : {}),
				...(built.intents.length ? { intents_built_on_it: built.intents } : {}),
				...(built.records.length ? { records_from_those_intents: built.records } : {}),
				...(built.intents.length
					? { next: "Check the intents built on this record: stop or steer the ones that no longer make sense (security_stop_intent, security_steer_intent), and look at what they recorded; a record that rests on the refuted one may need security_judge_record too." }
					: {}),
			};
		}
		if (input.decision === "upheld") {
			const refuted = node.state === "dismissed" && ["refuted", "retracted"].includes(node.body.triage?.cause);
			if (!disputes.length && !revisions.length && !refuted) fail(`${nodeLabel(node)} is neither disputed nor refuted and has no proposed changes; there is nothing to uphold`);
			updateNode(db, nodeId, {
				state: refuted ? active : node.state,
				body: {
					disputes: closeDisputes(node, "rejected", reason),
					...(revisions.length ? { revisions: closeRevisions(node, reason) } : {}),
					...(refuted ? { triage: { state: active, reason, at: nowIso() } } : {}),
				},
			});
			addEvent(db, runId, "record_judged", "planner", `${nodeLabel(node)} upheld${refuted ? " and restored" : ""}: ${reason}`, nodeId);
			return { id: nodeId, state: refuted ? active : node.state, ...(refuted && node.body.triage?.cause === "refuted" ? { note: "Goals reopened when it was refuted stay open; prove them again with security_prove_goal." } : {}) };
		}
		if (input.decision !== "amended") fail("decision must be refuted, upheld, or amended");
		if (node.kind !== "finding") fail("only a finding can be amended");
		if (node.state !== "reported") fail(`${nodeLabel(node)} is ${node.state}; only a reported finding can be amended`);
		if (input.severity && !SEVERITIES.includes(input.severity)) fail(`severity must be one of ${SEVERITIES.join(", ")}`);
		if (input.verification_status && !["confirmed", "likely"].includes(input.verification_status)) fail("verification_status must be confirmed or likely");
		const accept = unique(input.accept ?? []);
		for (const id of accept)
			if (!revisions.some((r) => r.fact_id === id))
				fail(
					`accept names ${labelOf(db, id, runId)}, which proposes no open change of ${nodeLabel(node)}${revisions.length ? `; open proposals: ${labelsOf(db, revisions.map((r) => r.fact_id), runId).join(", ")}` : ""}`,
				);
		const wanted: FindingChanges = {
			...Object.assign({}, ...revisions.filter((r) => accept.includes(r.fact_id)).map((r) => r.changes)),
			...(input.changes ?? {}),
			...(input.severity ? { severity: input.severity } : {}),
		};
		const changing = REVISABLE_FIELDS.some((k) => wanted[k] !== undefined);
		if (!changing && !input.verification_status) fail("amended needs severity, verification_status, changes, or accept");
		const checked = changing ? checkChanges(db, node, wanted, "changes") : { changes: {}, warnings: [] };
		const meta = { reason, evidence_ids: unique([...evidence, ...accept]), by: "planner" };
		const made = [...applyChanges(db, node, checked.changes, meta), ...amend(db, getNodeRow(db, nodeId)!, { verification: input.verification_status }, meta)];
		if (!made.length) fail(`${nodeLabel(node)} already has these values`);
		const fresh = getNodeRow(db, nodeId)!;
		if (disputes.length || revisions.length)
			updateNode(db, nodeId, {
				body: { ...(disputes.length ? { disputes: closeDisputes(fresh, "amended", reason) } : {}), ...(revisions.length ? { revisions: closeRevisions(fresh, reason, accept) } : {}) },
			});
		return {
			id: nodeId,
			state: node.state,
			amended: made.map((m) => (m.field === "severity" || m.field === "verification" ? `${m.field} ${m.from} -> ${m.to}` : m.field)),
			...(revisions.length ? { proposals: { accepted: accept, rejected: revisions.map((r) => r.fact_id).filter((id) => !accept.includes(id)) } } : {}),
			...(checked.warnings.length ? { warnings: checked.warnings } : {}),
		};
	});
}

export function recordFacts(db: Db, intentId: number, facts: FactInput[]): { ids: number[]; notes?: string[] } {
	return transaction(db, () => {
		const intent = requireWorkerIntent(db, intentId);
		if (!Array.isArray(facts) || facts.length === 0) fail("facts must contain at least one fact");
		const notes: string[] = [];
		const ids = facts.map((f) => {
			if (f.confidence !== "observed" && f.confidence !== "inferred") fail("confidence must be observed or inferred");
			const id = insertNode(
				db,
				intent.run_id,
				"fact",
				"recorded",
				nonEmpty(f.title, "facts[].title"),
				{
					detail: f.detail ?? "",
					evidence: nonEmpty(f.evidence, "facts[].evidence"),
					confidence: f.confidence,
					artifact_paths: f.artifact_paths ?? [],
					...(f.language_issues?.length ? { language_issues: f.language_issues } : {}),
				},
				`worker:${intentId}`,
			);
			addEdge(db, intent.run_id, intentId, "yields", id);
			linkComponents(db, intent.run_id, id, f.component_ids, "observed");
			addEvent(db, intent.run_id, "fact_recorded", `worker:${intentId}`, `${labelOf(db, id)}: ${f.title}`, id);
			notes.push(...linkFact(db, intent, id, f));
			return id;
		});
		return notes.length ? { ids, notes } : { ids };
	});
}

export interface FindingInput {
	title: string;
	severity: Severity;
	category: string;
	cwe?: string;
	affected_component_ids?: number[];
	description: string;
	impact: string;
	evidence: string;
	verification: { status: "confirmed" | "likely"; method: "source_review" | "behavioral_observation" | "configuration_review"; summary: string };
	remediation: string;
	references?: string[];
	artifact_paths?: string[];
	/** Set by the worker tool when the text was recorded despite language problems (src/mcp/tools.ts). */
	language_issues?: string[];
}

/** The category is a fixed type, so reports can count findings by type (docs/DESIGN.md §17.6). */
function findingCategory(value: unknown): string {
	const text = String(value ?? "");
	const family = exactType(text) ? undefined : exactFamily(text);
	if (family) fail(`category ${family} is a family of types, not a type; choose one of: ${typesOfFamily(family).join(", ")}.\n\n${FINDING_TYPE_HELP}`);
	return exactType(text) ?? fail(`category must be one of the types below.\n\n${FINDING_TYPE_HELP}`);
}

/** The CWE must exist and be usable for mapping (docs/DESIGN.md §17.12); none when empty. */
function findingCwe(value: unknown): string | null {
	const cwe = value === undefined || value === null || !String(value).trim() ? null : (normalizeCwe(String(value)) ?? fail('cwe must look like "CWE-639"; omit it when unsure'));
	if (cwe) {
		const check = checkCwe(cwe);
		if (check.error) fail(check.error);
	}
	return cwe;
}

/** Broad CWE entries and a category the CWE does not usually have only warn. */
function cweWarnings(category: string, cwe: string | null, cweChanged: boolean): string[] {
	const warnings: string[] = [];
	if (!cwe) return warnings;
	const check = checkCwe(cwe);
	if (cweChanged && check.warning) warnings.push(check.warning);
	const cweType = typeFromCwe(cwe);
	if (cweType && category === "other") warnings.push(`category is other, so the report counts this finding as ${cweType}, the type of ${cwe}.`);
	else if (cweType && cweType !== category)
		warnings.push(
			`category ${category} differs from ${cweType}, the type usually given to ${cwe}. The finding was recorded and the report counts it as ${category}. For later findings, pick the type that names the defect itself (a general or result type only when no specific type does), and check that the CWE is the most specific match.`,
		);
	return warnings;
}

export function reportFinding(db: Db, intentId: number, f: FindingInput): { id: number; warnings?: string[] } {
	return transaction(db, () => {
		const intent = requireWorkerIntent(db, intentId);
		if (!SEVERITIES.includes(f.severity)) fail(`severity must be one of ${SEVERITIES.join(", ")}`);
		const category = findingCategory(f.category);
		const cwe = findingCwe(f.cwe);
		const warnings = cweWarnings(category, cwe, true);
		const v = f.verification ?? fail("verification is required");
		if (v.status !== "confirmed" && v.status !== "likely") fail("verification.status must be confirmed or likely");
		if (!["source_review", "behavioral_observation", "configuration_review"].includes(v.method))
			fail("verification.method must be source_review, behavioral_observation, or configuration_review");
		const id = insertNode(
			db,
			intent.run_id,
			"finding",
			"reported",
			nonEmpty(f.title, "title"),
			{
				description: nonEmpty(f.description, "description"),
				impact: nonEmpty(f.impact, "impact"),
				evidence: nonEmpty(f.evidence, "evidence"),
				verification: { status: v.status, method: v.method, summary: nonEmpty(v.summary, "verification.summary") },
				remediation: nonEmpty(f.remediation, "remediation"),
				references: f.references ?? [],
				artifact_paths: f.artifact_paths ?? [],
				...(f.language_issues?.length ? { language_issues: f.language_issues } : {}),
			},
			`worker:${intentId}`,
		);
		db.prepare("INSERT INTO finding_attrs(node_id, severity, category, cwe, verification_status, verification_method) VALUES (?,?,?,?,?,?)").run(
			id,
			f.severity,
			category,
			cwe,
			v.status,
			v.method,
		);
		addEdge(db, intent.run_id, intentId, "yields", id);
		linkComponents(db, intent.run_id, id, f.affected_component_ids, "affected");
		addEvent(db, intent.run_id, "finding_reported", `worker:${intentId}`, `${labelOf(db, id)} [${f.severity}] ${f.title}`, id);
		return warnings.length ? { id, warnings } : { id };
	});
}

export function setFindingState(
	db: Db,
	runId: number,
	findingId: number,
	input: { state: "reported" | "duplicate" | "dismissed"; duplicate_of?: number; reason: string } & GoalDecisions,
): { id: number; state: string; goals_reopened?: number[]; goals_kept?: number[] } {
	return transaction(db, () => {
		const finding = requireNode(db, runId, findingId, ["finding"], "finding");
		const reason = nonEmpty(input.reason, "reason");
		if (!["reported", "duplicate", "dismissed"].includes(input.state)) fail("state must be reported, duplicate, or dismissed");
		db.prepare("DELETE FROM edges WHERE src = ? AND rel = 'duplicates'").run(findingId);
		if (input.state === "duplicate") {
			if (!input.duplicate_of) fail("duplicate_of is required when state is duplicate");
			const canonical = requireNode(
				db,
				runId,
				input.duplicate_of!,
				["finding"],
				"duplicate_of",
				(n) =>
					`${nodeLabel(n, runId)} belongs to run #${n.run_id}; duplicate_of must name a finding of this run. Keep this finding reported: /security-review report merges the same weakness found by different runs.`,
			);
			if (canonical.id === findingId) fail("a finding cannot duplicate itself");
			if (canonical.state !== "reported") fail(`${nodeLabel(canonical)} is ${canonical.state}; point duplicate_of at a reported finding`);
			addEdge(db, runId, findingId, "duplicates", canonical.id);
			// Goals proved by the duplicate stay proved through the canonical finding.
			for (const r of db.prepare("SELECT dst FROM edges WHERE src = ? AND rel = 'proves'").all(findingId) as Row[]) addEdge(db, runId, canonical.id, "proves", r.dst);
			// Affected components of the duplicate carry over as well.
			for (const r of db.prepare("SELECT component_id FROM node_components WHERE node_id = ? AND role = 'affected'").all(findingId) as Row[])
				db.prepare("INSERT OR IGNORE INTO node_components(node_id, component_id, role) VALUES (?,?, 'affected')").run(canonical.id, r.component_id);
		}
		// A dismissed finding stops counting as evidence for the goals it proved.
		const goals = input.state === "dismissed" && finding.state === "reported" ? settleGoals(db, runId, findingId, input, `${nodeLabel(finding)} was dismissed`) : { reopened: [], kept: [] };
		if (input.state === "dismissed") db.prepare("DELETE FROM edges WHERE src = ? AND rel = 'proves'").run(findingId);
		updateNode(db, findingId, {
			state: input.state,
			body: {
				triage: { state: input.state, duplicate_of: input.duplicate_of ?? null, reason, at: nowIso() },
				...(input.state === "dismissed" && openDisputes(finding).length ? { disputes: closeDisputes(finding, "accepted", reason) } : {}),
				...(input.state !== "reported" && openRevisions(finding).length ? { revisions: closeRevisions(finding, reason) } : {}),
			},
		});
		addEvent(db, runId, "finding_state", "planner", `${nodeLabel(finding)} ${input.state}${input.duplicate_of ? ` of ${labelOf(db, input.duplicate_of)}` : ""}: ${reason}`, findingId);
		return { id: findingId, state: input.state, ...(goals.reopened.length ? { goals_reopened: goals.reopened } : {}), ...(goals.kept.length ? { goals_kept: goals.kept } : {}) };
	});
}

/** Reported findings in the same run that look like the same weakness (title tokens or shared component + category). */
export function similarFindings(db: Db, findingId: number): number[] {
	const f = getNodeRow(db, findingId);
	if (!f || f.kind !== "finding") return [];
	const attrs = db.prepare("SELECT category FROM finding_attrs WHERE node_id = ?").get(findingId) as Row | undefined;
	const mine = tokens(f.title);
	const comps = new Set((db.prepare("SELECT component_id FROM node_components WHERE node_id = ?").all(findingId) as Row[]).map((r) => r.component_id));
	const others = db
		.prepare("SELECT n.id, n.title, fa.category FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.run_id = ? AND n.kind = 'finding' AND n.state = 'reported' AND n.id <> ?")
		.all(f.run_id, findingId) as Row[];
	return others
		.filter((o) => {
			if (similarity(mine, tokens(o.title)) >= 0.3) return true;
			if (o.category !== attrs?.category) return false;
			const theirs = (db.prepare("SELECT component_id FROM node_components WHERE node_id = ?").all(o.id) as Row[]).map((r) => r.component_id);
			return theirs.some((c) => comps.has(c));
		})
		.map((o) => o.id);
}

export interface LeadInput {
	title: string;
	evidence: string;
	rationale?: string;
	component_ids?: number[];
}

export function completeIntent(
	db: Db,
	intentId: number,
	input: { outcome: "done" | "blocked" | "exhausted"; summary: string; leads?: LeadInput[] },
): void {
	transaction(db, () => {
		const intent = requireWorkerIntent(db, intentId);
		if (!["done", "blocked", "exhausted"].includes(input.outcome)) fail("outcome must be done, blocked, or exhausted");
		if (intent.body.outcome) fail("security_complete_intent was already called for this intent; stop now");
		const leads = (input.leads ?? []).map((l, i) => {
			for (const c of unique(l.component_ids ?? []))
				if (!db.prepare("SELECT 1 FROM components WHERE id = ?").get(c)) fail(`leads[${i}].component_ids: component #${c} does not exist`);
			return {
				title: nonEmpty(l.title, `leads[${i}].title`),
				evidence: nonEmpty(l.evidence, `leads[${i}].evidence`),
				rationale: l.rationale ?? "",
				component_ids: unique(l.component_ids ?? []),
			};
		});
		updateNode(db, intentId, {
			body: {
				outcome: {
					outcome: input.outcome,
					summary: nonEmpty(input.summary, "summary"),
					leads,
					at: nowIso(),
				},
			},
		});
		addEvent(db, intent.run_id, "intent_outcome", `worker:${intentId}`, `${nodeLabel(intent)} reported ${input.outcome}`, intentId);
	});
}

// ── components ──────────────────────────────────────────────────

export interface ComponentInput {
	ref: string;
	kind: string;
	locator: string;
	name?: string;
	attrs?: Record<string, unknown>;
	/** Local ref of another component in the same call, or an existing component id. */
	parent?: string | number;
}

export interface RelationInput {
	from: string | number;
	to: string | number;
	rel: string;
}

export interface ComponentRow {
	id: number;
	category: string;
	kind: ComponentKind;
	natural_key: string;
	name: string;
	parent_id: number | null;
	attrs: Record<string, unknown>;
	first_run_id: number | null;
	last_run_id: number | null;
}

function toComponent(row: Row | undefined): ComponentRow | undefined {
	return row ? { ...(row as ComponentRow), attrs: parseJson(row.attrs, {}) } : undefined;
}

export function getComponentRow(db: Db, id: number): ComponentRow | undefined {
	return toComponent(db.prepare("SELECT * FROM components WHERE id = ?").get(id) as Row | undefined);
}

function upsertOne(
	db: Db,
	runId: number,
	cwd: string,
	kind: ComponentKind,
	locator: string,
	explicitParentId: number | undefined,
	extra: { name?: string; attrs?: Record<string, unknown> },
	depth = 0,
): number {
	if (depth > 4) fail("component parent chain is too deep");
	const parentRow = explicitParentId ? getComponentRow(db, explicitParentId) : undefined;
	if (explicitParentId && !parentRow) fail(`parent component #${explicitParentId} does not exist`);
	let parsed;
	try {
		parsed = parseComponent(kind, locator, { cwd, parentKey: parentRow?.natural_key, parentKind: parentRow?.kind });
	} catch (error) {
		if (error instanceof LocatorError) fail(error.message);
		throw error;
	}
	let parentId = explicitParentId;
	if (!parentId && parsed.parent) parentId = upsertOne(db, runId, cwd, parsed.parent.kind, parsed.parent.locator, undefined, {}, depth + 1);
	const now = nowIso();
	const existing = db.prepare("SELECT * FROM components WHERE natural_key = ?").get(parsed.naturalKey) as Row | undefined;
	let id: number;
	if (existing) {
		const attrs = { ...parseJson<Row>(existing.attrs, {}), ...parsed.attrs, ...(extra.attrs ?? {}) };
		db.prepare("UPDATE components SET attrs = ?, last_run_id = ?, parent_id = COALESCE(parent_id, ?), name = ?, updated_at = ? WHERE id = ?").run(
			JSON.stringify(attrs),
			runId,
			parentId ?? null,
			extra.name?.trim() || existing.name,
			now,
			existing.id,
		);
		id = existing.id;
	} else {
		const r = db
			.prepare(
				"INSERT INTO components(category, kind, natural_key, name, parent_id, attrs, first_run_id, last_run_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
			)
			.run(
				parsed.category,
				parsed.kind,
				parsed.naturalKey,
				extra.name?.trim() || parsed.name,
				parentId ?? null,
				JSON.stringify({ ...parsed.attrs, ...(extra.attrs ?? {}) }),
				runId,
				runId,
				now,
				now,
			);
		id = Number(r.lastInsertRowid);
	}
	db.prepare("INSERT OR IGNORE INTO run_components(run_id, component_id) VALUES (?,?)").run(runId, id);
	return id;
}

export function upsertComponents(
	db: Db,
	runId: number,
	actor: string,
	cwd: string,
	components: ComponentInput[],
	relations: RelationInput[] = [],
): { ids: Record<string, number> } {
	return transaction(db, () => {
		const refs: Record<string, number> = {};
		const pending = [...(components ?? [])];
		// Resolve components whose parent ref is defined later in the same call.
		for (let guard = 0; pending.length && guard < 1000; guard++) {
			const c = pending.shift()!;
			const ref = nonEmpty(c.ref, "components[].ref");
			if (!isComponentKind(c.kind)) fail(`unknown component kind "${c.kind}"`);
			let parentId: number | undefined;
			if (typeof c.parent === "number") parentId = c.parent;
			else if (typeof c.parent === "string" && c.parent) {
				if (/^\d+$/.test(c.parent)) parentId = Number(c.parent);
				else if (refs[c.parent] !== undefined) parentId = refs[c.parent];
				else if (pending.some((p) => p.ref === c.parent)) {
					pending.push(c);
					continue;
				} else fail(`components[${ref}].parent "${c.parent}" is neither an id nor a ref in this call`);
			}
			refs[ref] = upsertOne(db, runId, cwd, c.kind as ComponentKind, nonEmpty(c.locator, `components[${ref}].locator`), parentId, {
				name: c.name,
				attrs: c.attrs,
			});
		}
		const resolveRef = (v: string | number) => {
			if (typeof v === "number") return getComponentRow(db, v)?.id ?? fail(`component #${v} does not exist`);
			if (/^\d+$/.test(v)) return getComponentRow(db, Number(v))?.id ?? fail(`component #${v} does not exist`);
			return refs[v] ?? fail(`relation endpoint "${v}" is neither an id nor a ref in this call`);
		};
		for (const rel of relations ?? []) {
			if (!(COMPONENT_RELATIONS as readonly string[]).includes(rel.rel)) fail(`relation must be one of ${COMPONENT_RELATIONS.join(", ")}`);
			const src = resolveRef(rel.from);
			const dst = resolveRef(rel.to);
			if (src === dst) continue;
			db.prepare("INSERT OR IGNORE INTO component_edges(src, dst, rel, first_run_id) VALUES (?,?,?,?)").run(src, dst, rel.rel as ComponentRelation, runId);
		}
		const n = Object.keys(refs).length;
		if (n) addEvent(db, runId, "components_upserted", actor, `${n} component(s) recorded`);
		return { ids: refs };
	});
}

export function listComponents(
	db: Db,
	opts: { q?: string; kind?: string; runId?: number; limit?: number; cursor?: number },
): { components: Array<Pick<ComponentRow, "id" | "kind" | "name" | "natural_key" | "parent_id">>; next_cursor: number | null; total: number } {
	const where: string[] = [];
	const args: Array<string | number> = [];
	if (opts.kind) {
		where.push("c.kind = ?");
		args.push(opts.kind);
	}
	if (opts.q) {
		where.push("(c.name LIKE ? OR c.natural_key LIKE ?)");
		args.push(`%${opts.q}%`, `%${opts.q}%`);
	}
	if (opts.runId) {
		where.push("c.id IN (SELECT component_id FROM run_components WHERE run_id = ?)");
		args.push(opts.runId);
	}
	const filter = where.length ? `WHERE ${where.join(" AND ")}` : "";
	const total = (db.prepare(`SELECT COUNT(*) c FROM components c ${filter}`).get(...args) as { c: number }).c;
	const limit = clampLimit(opts.limit, 20, 100);
	const rows = db
		.prepare(`SELECT c.id, c.kind, c.name, c.natural_key, c.parent_id FROM components c ${filter} ${filter ? "AND" : "WHERE"} c.id > ? ORDER BY c.id LIMIT ?`)
		.all(...args, opts.cursor ?? 0, limit + 1) as Row[];
	const more = rows.length > limit;
	const page = rows.slice(0, limit) as Array<Pick<ComponentRow, "id" | "kind" | "name" | "natural_key" | "parent_id">>;
	return { components: page, next_cursor: more ? page[page.length - 1]!.id : null, total };
}

/** A component as the control panel's tree shows it (docs/DESIGN.md §24.7). */
export interface ComponentTreeRow extends ComponentRow {
	/** The run being viewed registered or worked on it. */
	in_run: boolean;
	/** Reported findings of any run that name this component. */
	findings: Array<{ id: number; severity: Severity }>;
}

/** Every component of this directory, with the reported findings on each. Two queries, whatever the size. */
export function componentTree(db: Db, runId?: number): ComponentTreeRow[] {
	const inRun = new Set(runId ? (db.prepare("SELECT component_id FROM run_components WHERE run_id = ?").all(runId) as Row[]).map((r) => r.component_id as number) : []);
	const findings = new Map<number, Array<{ id: number; severity: Severity }>>();
	for (const r of db
		.prepare(
			`SELECT DISTINCT nc.component_id, n.id, fa.severity FROM node_components nc JOIN nodes n ON n.id = nc.node_id
       JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.kind = 'finding' AND n.state = 'reported' ORDER BY n.id`,
		)
		.all() as Row[]) {
		const list = findings.get(r.component_id) ?? [];
		list.push({ id: r.id, severity: r.severity });
		findings.set(r.component_id, list);
	}
	return (db.prepare("SELECT * FROM components ORDER BY id").all() as Row[]).map((r) => {
		const c = toComponent(r)!;
		return { ...c, in_run: inRun.has(c.id), findings: findings.get(c.id) ?? [] };
	});
}

/** The findings and facts recorded about one component, newest first, across runs. */
export function componentRecords(db: Db, id: number): { findings: Row[]; facts: Row[]; set_aside: number } {
	const rows = db
		.prepare(
			`SELECT DISTINCT n.id, n.seq, n.run_id, n.kind, n.state, n.title, fa.severity, fa.verification_status, json_extract(n.body, '$.confidence') confidence
       FROM node_components nc JOIN nodes n ON n.id = nc.node_id LEFT JOIN finding_attrs fa ON fa.node_id = n.id
       WHERE nc.component_id = ? AND n.kind IN ('fact','finding') ORDER BY n.id DESC`,
		)
		.all(id) as Row[];
	const rank = (s: string) => SEVERITIES.indexOf(s as Severity);
	return {
		findings: rows.filter((r) => r.kind === "finding" && r.state === "reported").sort((a, b) => rank(a.severity) - rank(b.severity) || b.id - a.id),
		facts: rows.filter((r) => r.kind === "fact" && r.state === "recorded"),
		set_aside: rows.filter((r) => r.state === "dismissed" || r.state === "duplicate").length,
	};
}

export function componentCounts(db: Db, runId?: number): Record<string, number> {
	const rows = (
		runId
			? db.prepare("SELECT category, COUNT(*) c FROM components WHERE id IN (SELECT component_id FROM run_components WHERE run_id = ?) GROUP BY category").all(runId)
			: db.prepare("SELECT category, COUNT(*) c FROM components GROUP BY category").all()
	) as Row[];
	const out: Record<string, number> = { web: 0, code: 0, mobile: 0, binary: 0 };
	for (const r of rows) out[r.category] = r.c;
	return out;
}

export function getComponentDetail(db: Db, id: number, depth = 1): Row {
	const c = getComponentRow(db, id) ?? fail(`component #${id} not found`);
	const brief = (row: Row | undefined) => (row ? { id: row.id, kind: row.kind, name: row.name } : undefined);
	const parent = c.parent_id ? brief(db.prepare("SELECT id, kind, name FROM components WHERE id = ?").get(c.parent_id) as Row) : undefined;
	const children = (db.prepare("SELECT id, kind, name FROM components WHERE parent_id = ? ORDER BY id LIMIT 50").all(id) as Row[]).map(brief);
	const related: Row[] = [];
	let frontier = [id];
	const seen = new Set([id]);
	for (let d = 0; d < Math.max(1, Math.min(3, depth)); d++) {
		const next: number[] = [];
		for (const cid of frontier) {
			for (const e of db
				.prepare(
					`SELECT 'out' dir, e.rel, c.id, c.kind, c.name FROM component_edges e JOIN components c ON c.id = e.dst WHERE e.src = ?
           UNION ALL SELECT 'in' dir, e.rel, c.id, c.kind, c.name FROM component_edges e JOIN components c ON c.id = e.src WHERE e.dst = ?`,
				)
				.all(cid, cid) as Row[]) {
				if (seen.has(e.id)) continue;
				seen.add(e.id);
				related.push({ from: cid, ...e });
				next.push(e.id);
			}
		}
		frontier = next;
	}
	const nodes = (db
		.prepare(
			`SELECT n.id, n.run_id, n.kind, n.state, n.title, nc.role FROM node_components nc JOIN nodes n ON n.id = nc.node_id
       WHERE nc.component_id = ? ORDER BY n.id DESC LIMIT 50`,
		)
		.all(id) as Row[]);
	return { ...c, parent, children, related, records: nodes };
}

// ── reads ───────────────────────────────────────────────────────

export function getNodeDetail(db: Db, id: number): Row {
	const node = getNodeRow(db, id) ?? fail(`node #${id} not found`);
	const out = (db
		.prepare("SELECT e.rel, n.id, n.kind, n.state, n.title FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? ORDER BY n.id")
		.all(id) as Row[]);
	const inc = (db
		.prepare("SELECT e.rel, n.id, n.kind, n.state, n.title FROM edges e JOIN nodes n ON n.id = e.src WHERE e.dst = ? ORDER BY n.id")
		.all(id) as Row[]);
	const components = db
		.prepare("SELECT c.id, c.kind, c.name, nc.role FROM node_components nc JOIN components c ON c.id = nc.component_id WHERE nc.node_id = ?")
		.all(id);
	const attrs = node.kind === "finding" ? db.prepare("SELECT severity, category, cwe, verification_status, verification_method FROM finding_attrs WHERE node_id = ?").get(id) : undefined;
	return { ...node, ...(attrs ? { attrs } : {}), edges_out: out, edges_in: inc, components };
}

export function listFacts(
	db: Db,
	opts: { runId: number; q?: string; intentId?: number; confidence?: string; limit?: number; beforeId?: number },
): { facts: Row[]; total: number; has_more: boolean } {
	const where = ["n.run_id = ?", "n.kind = 'fact'", "n.state = 'recorded'"];
	const args: Array<string | number> = [opts.runId];
	if (opts.intentId) {
		where.push("n.id IN (SELECT dst FROM edges WHERE src = ? AND rel = 'yields')");
		args.push(opts.intentId);
	}
	if (opts.confidence) {
		where.push("json_extract(n.body, '$.confidence') = ?");
		args.push(opts.confidence);
	}
	if (opts.q) {
		where.push("(n.title LIKE ? OR n.body LIKE ?)");
		args.push(`%${opts.q}%`, `%${opts.q}%`);
	}
	const filter = where.join(" AND ");
	const total = (db.prepare(`SELECT COUNT(*) c FROM nodes n WHERE ${filter}`).get(...args) as { c: number }).c;
	const limit = clampLimit(opts.limit, 20, 100);
	const rows = db
		.prepare(
			`SELECT n.id, n.title, json_extract(n.body, '$.confidence') confidence, json_extract(n.body, '$.evidence') evidence,
              (SELECT src FROM edges WHERE dst = n.id AND rel = 'yields') from_intent, n.created_at, json_extract(n.body, '$.disputes') disputes
       FROM nodes n WHERE ${filter} AND n.id < ? ORDER BY n.id DESC LIMIT ?`,
		)
		.all(...args, opts.beforeId ?? Number.MAX_SAFE_INTEGER, limit + 1) as Row[];
	return { facts: rows.slice(0, limit).map(({ disputes, ...r }) => ({ ...r, evidence: truncate(r.evidence ?? "", 240), ...disputedBy(disputes) })), total, has_more: rows.length > limit };
}

/** `disputed_by` for a list row, from the stored disputes of the record. */
function disputedBy(disputes: unknown): { disputed_by?: number[] } {
	const open = parseJson<Dispute[]>(typeof disputes === "string" ? disputes : "[]", []).filter((d) => d.status === "open");
	return open.length ? { disputed_by: open.map((d) => d.fact_id) } : {};
}

const SEVERITY_ORDER = "CASE fa.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END";

export function listFindings(db: Db, opts: { runId: number; severity?: string; state?: string; q?: string }): Row[] {
	const where = ["n.run_id = ?", "n.kind = 'finding'"];
	const args: Array<string | number> = [opts.runId];
	where.push(opts.state ? "n.state = ?" : "n.state = 'reported'");
	if (opts.state) args.push(opts.state);
	if (opts.severity) {
		where.push("fa.severity = ?");
		args.push(opts.severity);
	}
	if (opts.q) {
		where.push("(n.title LIKE ? OR n.body LIKE ?)");
		args.push(`%${opts.q}%`, `%${opts.q}%`);
	}
	const rows = db
		.prepare(
			`SELECT n.id, n.title, n.state, fa.severity, fa.category, fa.cwe, fa.verification_status, fa.verification_method,
              (SELECT src FROM edges WHERE dst = n.id AND rel = 'yields') from_intent, json_extract(n.body, '$.disputes') disputes
       FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE ${where.join(" AND ")} ORDER BY ${SEVERITY_ORDER}, n.id`,
		)
		.all(...args) as Row[];
	return rows.map(({ disputes, ...r }) => ({
		...r,
		...disputedBy(disputes),
		affected_components: db
			.prepare("SELECT c.id, c.kind, c.name FROM node_components nc JOIN components c ON c.id = nc.component_id WHERE nc.node_id = ? AND nc.role = 'affected'")
			.all(r.id),
	}));
}

/** Intents created with this intent among their parent_ids (follow-up work on its leads). */
export function derivedIntents(db: Db, intentId: number): number[] {
	return (db
		.prepare("SELECT e.src FROM edges e JOIN nodes n ON n.id = e.src WHERE e.dst = ? AND e.rel = 'derived_from' AND n.kind = 'intent' ORDER BY e.src")
		.all(intentId) as Row[]).map((r) => r.src as number);
}

/**
 * Intents whose work this intent builds on: intents listed in parent_ids, and the intents that
 * recorded the facts or findings listed in parent_ids. Nearest first, deduplicated.
 */
export function upstreamIntents(db: Db, intentId: number): number[] {
	const out: number[] = [];
	for (const p of db.prepare("SELECT n.id, n.kind FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'derived_from' ORDER BY n.id").all(intentId) as Row[]) {
		if (p.kind === "intent") out.push(p.id as number);
		else for (const r of db.prepare("SELECT src FROM edges WHERE dst = ? AND rel = 'yields'").all(p.id) as Row[]) out.push(r.src as number);
	}
	return unique(out).filter((id) => id !== intentId);
}

export function yieldedBy(db: Db, intentId: number): Row[] {
	return db
		.prepare(
			`SELECT n.id, n.kind, n.state, n.title, fa.severity FROM edges e JOIN nodes n ON n.id = e.dst LEFT JOIN finding_attrs fa ON fa.node_id = n.id
       WHERE e.src = ? AND e.rel = 'yields' ORDER BY n.id`,
		)
		.all(intentId) as Row[];
}

export function workerReport(db: Db, runId: number, intentId: number): Row {
	const intent = requireNode(db, runId, intentId, ["intent"], "intent");
	return {
		intent_id: intent.id,
		title: intent.title,
		state: intent.state,
		method: intent.body.method,
		done_when: intent.body.done_when ?? null,
		outcome: intent.body.outcome ?? null,
		followed_up_by_intents: derivedIntents(db, intentId),
		completion: intent.body.completion ?? null,
		cancel: intent.body.cancel ?? null,
		recorded: yieldedBy(db, intentId),
		worker_session_file: intent.body.completion?.session_file ?? null,
	};
}

export function searchHistory(
	db: Db,
	opts: { q: string; kinds?: string[]; runId?: number; excludeRunId?: number; limit?: number },
): Row[] {
	const q = nonEmpty(opts.q, "q");
	const limit = clampLimit(opts.limit, 20, 50);
	const kinds = opts.kinds?.length ? opts.kinds : ["fact", "finding", "intent"];
	const kindFilter = `n.kind IN (${kinds.map(() => "?").join(",")})`;
	const runFilter = opts.runId ? "AND n.run_id = ?" : opts.excludeRunId ? "AND n.run_id <> ?" : "";
	const runArg = opts.runId ?? opts.excludeRunId;
	const args = [...kinds, ...(runArg ? [runArg] : [])];
	let rows: Row[];
	if (q.length >= 3) {
		const match = `"${q.replace(/"/g, '""')}"`;
		rows = db
			.prepare(
				`SELECT n.id, n.run_id, n.kind, n.state, n.title FROM node_fts f JOIN nodes n ON n.id = f.rowid
         WHERE node_fts MATCH ? AND ${kindFilter} ${runFilter} ORDER BY n.id DESC LIMIT ?`,
			)
			.all(match, ...args, limit) as Row[];
	} else {
		rows = db
			.prepare(`SELECT n.id, n.run_id, n.kind, n.state, n.title FROM nodes n WHERE (n.title LIKE ? OR n.body LIKE ?) AND ${kindFilter} ${runFilter} ORDER BY n.id DESC LIMIT ?`)
			.all(`%${q}%`, `%${q}%`, ...args, limit) as Row[];
	}
	return rows;
}

export function maxEventId(db: Db, runId?: number): number {
	const row = (runId
		? db.prepare("SELECT COALESCE(MAX(id), 0) m FROM run_events WHERE run_id = ?").get(runId)
		: db.prepare("SELECT COALESCE(MAX(id), 0) m FROM run_events").get()) as { m: number };
	return row.m;
}

export function eventsSince(db: Db, runId: number, cursor: number, limit = 200): Row[] {
	return db.prepare("SELECT * FROM run_events WHERE run_id = ? AND id > ? ORDER BY id LIMIT ?").all(runId, cursor, limit) as Row[];
}

/** Resolve an artifact path given by a worker against its artifact directory. */
export function resolveArtifact(artifactDir: string, path: string): string {
	return resolve(artifactDir, path);
}
