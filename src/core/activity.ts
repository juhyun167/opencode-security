// Command-level activity of a run (docs/DESIGN.md §30): every tool call of the planner and the workers,
// and what they said, one row each. The web UI's Activity conversation reads it together with run_events.
//
// Rows are written by the opencode plugin from the sessions' tool and message events. A tool row
// is written as "running" when the tool starts and updated when it ends.
// Every write sets rev to one more than the table's highest, so a reader asking for rev > n sees new
// rows and rows that changed. Recording never disturbs the agent: every error is swallowed.
import type { Db } from "./db.ts";

/**
 * Tools that wait for the person running opencode: the run does not go on until they answer. The web UI
 * tells the user while one of them is open (docs/web-ui/DESIGN.md §7).
 */
export const USER_WAIT_TOOLS = ["ask_user_question", "request_policy_approval", "request_user_login"] as const;

export type ActivityLevel = "full" | "commands" | "off";
export const ACTIVITY_LEVELS: readonly ActivityLevel[] = ["full", "commands", "off"];

/** Characters kept: the one-line summary of a call, a message, and the end of a tool's output. */
export const ACTIVITY_LIMITS = { summary: 300, say: 2000, output: 1200 } as const;

/** "front": the user's opencode session, which scopes the run and answers the user; "planner": the planner's rounds. */
export type ActivityActor = "planner" | "worker" | "user" | "front";
export type ActivityState = "running" | "ok" | "error" | "aborted";

export interface ActivityRow {
	id: number;
	rev: number;
	run_id: number;
	intent_id: number | null;
	actor: ActivityActor;
	kind: "tool" | "say";
	tool: string | null;
	summary: string;
	detail: string | null;
	state: ActivityState | null;
	at: string;
	ended_at: string | null;
	duration_ms: number | null;
}

const TOOL_PREFIX = "security_";

// ── redaction ───────────────────────────────────────────────────

const SECRET_NAMES = "authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|token|secret|client[-_]?secret|password|passwd|pwd|passphrase|session[-_]?id|sessid|jsessionid|phpsessid|private[-_]?key";

const REDACTIONS: Array<[RegExp, string | ((...m: string[]) => string)]> = [
	// Header lines and curl -H/-b values: "Authorization: Bearer x", "Cookie: a=b; c=d".
	[new RegExp(`\\b(${SECRET_NAMES})(\\s*:\\s*)([^\\n"'\\\\]+)`, "gi"), (_m, name, sep) => `${name}${sep}***`],
	// name=value in query strings, forms, environment variables, and JSON-ish "name": "value".
	[new RegExp(`\\b(${SECRET_NAMES})(["']?\\s*=\\s*|"\\s*:\\s*")([^&\\s"',;]+)`, "gi"), (_m, name, sep) => `${name}${sep}***`],
	// curl -u user:pass and URL user information.
	[/(\s-u\s+|--user\s+)(['"]?)([^\s'":]+):([^\s'"]+)/g, (_m, flag, q, user) => `${flag}${q}${user}:***`],
	[/(\b[a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, (_m, scheme, user) => `${scheme}${user}:***@`],
	// Bearer and Basic credentials wherever they appear.
	[/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/g, (_m, kind) => `${kind} ***`],
	// Well-known token shapes.
	[/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*/g, "***jwt***"],
	[/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, "***"],
	[/\b(sk|pk|rk)-[A-Za-z0-9_-]{20,}\b/g, "***"],
	[/\b(ghp|gho|ghu|ghs|github_pat|glpat|xox[abpr])[-_][A-Za-z0-9_-]{16,}\b/g, "***"],
	[/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, "***private key***"],
];

/** Masks credentials that look like credentials. Pattern-based: it cannot catch every secret. */
export function redact(text: string): string {
	let out = text;
	for (const [re, to] of REDACTIONS) out = out.replace(re, to as never);
	return out;
}

const clip = (text: string, max: number) => (text.length <= max ? text : `${text.slice(0, max - 1)}…`);
const tail = (text: string, max: number) => (text.length <= max ? text : `…${text.slice(text.length - max + 1)}`);
const oneLine = (text: string) => text.replace(/\s*\\\n\s*/g, " ").replace(/\s+/g, " ").trim();

// ── summaries ───────────────────────────────────────────────────

/** The tool's name as shown: opencode-security's tools without their prefix. */
export function toolLabel(toolName: string): string {
	return toolName.startsWith(TOOL_PREFIX) ? toolName.slice(TOOL_PREFIX.length) : toolName;
}

const str = (v: unknown) => (typeof v === "string" ? v : v === undefined || v === null ? "" : JSON.stringify(v));
const count = (v: unknown, one: string, many = `${one}s`) => {
	const n = Array.isArray(v) ? v.length : 0;
	return `${n} ${n === 1 ? one : many}`;
};
const titles = (v: unknown) =>
	Array.isArray(v)
		? v
				.map((x) => (x && typeof x === "object" ? str((x as Record<string, unknown>).title) : ""))
				.filter(Boolean)
				.join("; ")
		: "";

/** One line saying what the call does, from its input. */
export function toolSummary(toolName: string, input: unknown): string {
	const a = (input && typeof input === "object" ? input : {}) as Record<string, any>;
	const name = toolLabel(toolName);
	let s: string;
	switch (name) {
		case "bash":
			s = str(a.command);
			break;
		case "read":
			s = `${str(a.path)}${a.offset ? `:${a.offset}` : ""}`;
			break;
		case "write":
		case "edit":
			s = str(a.path);
			break;
		case "grep":
			s = `${str(a.pattern)}${a.path ? `  in ${str(a.path)}` : ""}`;
			break;
		case "find":
			s = `${str(a.pattern)}${a.path ? `  in ${str(a.path)}` : ""}`;
			break;
		case "ls":
			s = str(a.path) || ".";
			break;
		case "browser":
			s = Array.isArray(a.args) ? a.args.map(str).join(" ") : "";
			break;
		// Ghidra (docs/DESIGN.md §8): the endpoint and its arguments.
		case "ghidra_call":
			s = `${str(a.endpoint)} ${a.params && typeof a.params === "object" ? JSON.stringify(a.params) : ""}`;
			break;
		case "ghidra_open":
			s = str(a.path);
			break;
		case "ghidra_reference":
			s = str(a.query);
			break;
		case "ghidra_close":
			s = str(a.program);
			break;
		case "record_facts":
			s = `${count(a.facts, "fact")}: ${titles(a.facts)}`;
			break;
		case "report_finding":
			s = `${str(a.severity)}: ${str(a.title)}`;
			break;
		case "complete_intent":
			s = `${str(a.outcome)}: ${str(a.summary)}`;
			break;
		case "add_intents":
			s = `${count(a.intents, "intent")}: ${titles(a.intents)}`;
			break;
		case "dispatch_intents":
		case "stop_intent":
		case "resume_intent":
		case "steer_intent": {
			const ids = Array.isArray(a.intent_ids) ? a.intent_ids : a.intent_id !== undefined ? [a.intent_id] : [];
			s = [ids.length ? ids.map((i: unknown) => (/^\d+$/.test(str(i)) ? `#${str(i)}` : str(i))).join(", ") : "", str(a.message ?? a.reason)].filter(Boolean).join(": ");
			break;
		}
		case "ask_user_question":
			s = Array.isArray(a.questions) ? a.questions.map((q: any) => str(q?.question)).filter(Boolean).join(" / ") : "";
			break;
		case "request_policy_approval":
			// With request_id the front session presents a request the planner drafted.
			s = a.request_id !== undefined ? `request #${a.request_id}` : [Array.isArray(a.rules) ? count(a.rules, "rule") : "", str(a.reason)].filter(Boolean).join(": ");
			break;
		case "request_user_login":
			s = [str(a.name), str(a.url), str(a.reason)].filter(Boolean).join(", ");
			break;
		case "upsert_components":
			s = count(a.components, "component");
			break;
		default: {
			const text = typeof a.query === "string" ? a.query : typeof a.url === "string" ? a.url : JSON.stringify(a);
			s = text === "{}" ? "" : text;
		}
	}
	return clip(redact(oneLine(s)), ACTIVITY_LIMITS.summary);
}

/** Tools whose output is worth keeping: what the agent looked at. opencode-security's own tools answer in JSON. */
const KEEP_OUTPUT = new Set(["bash", "browser", "grep", "find", "ls", "ghidra_call"]);

function resultText(result: unknown): string {
	const r = result as { content?: Array<{ type?: string; text?: string }> } | string | undefined;
	if (typeof r === "string") return r;
	return (r?.content ?? [])
		.filter((c) => c?.type === "text" && typeof c.text === "string")
		.map((c) => c.text)
		.join("\n");
}

/** The end of the tool's output, when it is worth showing (always for a failed call). */
export function toolOutput(toolName: string, result: unknown, isError: boolean): string | null {
	const name = toolLabel(toolName);
	const text = resultText(result).trimEnd();
	if (!text) return null;
	if (name === "read" && !isError) {
		const lines = text.split("\n").length;
		return `${lines} line${lines === 1 ? "" : "s"}`;
	}
	if (!isError && !KEEP_OUTPUT.has(name) && !name.startsWith("web_")) return null;
	return tail(redact(text), ACTIVITY_LIMITS.output);
}

/** The visible text of a message: the text blocks, without thinking or tool calls. */
export function messageText(message: unknown): { role: string; text: string } | undefined {
	const m = message as { role?: string; content?: unknown } | undefined;
	if (!m || (m.role !== "assistant" && m.role !== "user")) return undefined;
	const text =
		typeof m.content === "string"
			? m.content
			: Array.isArray(m.content)
				? m.content
						.filter((c: any) => c?.type === "text" && typeof c.text === "string")
						.map((c: any) => c.text as string)
						.join("\n\n")
				: "";
	const t = text.trim();
	return t ? { role: m.role, text: t } : undefined;
}

// ── store ───────────────────────────────────────────────────────

const NEXT_REV = "(SELECT COALESCE(MAX(rev), 0) + 1 FROM run_activity)";

export function insertActivity(
	db: Db,
	row: { run_id: number; intent_id: number | null; actor: ActivityActor; kind: "tool" | "say"; tool?: string | null; summary: string; detail?: string | null; state?: ActivityState | null; at?: string },
): number {
	const r = db
		.prepare(`INSERT INTO run_activity(rev, run_id, intent_id, actor, kind, tool, summary, detail, state, at) VALUES (${NEXT_REV},?,?,?,?,?,?,?,?,?)`)
		.run(row.run_id, row.intent_id, row.actor, row.kind, row.tool ?? null, row.summary, row.detail ?? null, row.state ?? null, row.at ?? new Date().toISOString());
	return Number(r.lastInsertRowid);
}

export function finishActivity(db: Db, id: number, state: ActivityState, detail: string | null, durationMs: number | null): void {
	db.prepare(`UPDATE run_activity SET rev = ${NEXT_REV}, state = ?, detail = ?, ended_at = ?, duration_ms = ? WHERE id = ? AND state = 'running'`).run(
		state,
		detail,
		new Date().toISOString(),
		durationMs,
		id,
	);
}

/**
 * Marks calls still open as aborted: the agent ended (or was stopped) before they returned. intentId
 * null closes the planner's calls.
 */
export function closeOpenActivity(db: Db, runId: number, intentId: number | null): number {
	const r = db
		.prepare(`UPDATE run_activity SET rev = ${NEXT_REV}, state = 'aborted', ended_at = ? WHERE run_id = ? AND state = 'running' AND intent_id IS ?`)
		.run(new Date().toISOString(), runId, intentId);
	return Number(r.changes);
}

// ── recorder ────────────────────────────────────────────────────

export interface RecorderOptions {
	db: () => Db | undefined;
	/** The run being recorded; undefined while there is none (nothing is written). */
	runId: () => number | undefined;
	actor: "planner" | "worker" | "front";
	intentId?: number;
	level: ActivityLevel | (() => ActivityLevel);
}

/** Turns a session's tool and message events into rows. One per planner or worker session. */
export class ActivityRecorder {
	private readonly open = new Map<string, { id: number; started: number }>();
	private readonly ignored = new Set<string>();

	private readonly opts: RecorderOptions;

	constructor(opts: RecorderOptions) {
		this.opts = opts;
	}

	private level(): ActivityLevel {
		return typeof this.opts.level === "function" ? this.opts.level() : this.opts.level;
	}

	private target(): { db: Db; runId: number } | undefined {
		if (this.level() === "off") return undefined;
		const db = this.opts.db();
		const runId = this.opts.runId();
		return db && runId ? { db, runId } : undefined;
	}

	private safely(work: () => void): void {
		try {
			work();
		} catch {
			// The record of activity is informational; it never disturbs the agent.
		}
	}

	toolStart(callId: string, toolName: string, input: unknown): void {
		const t = this.target();
		if (!t) return;
		this.safely(() => {
			const id = insertActivity(t.db, {
				run_id: t.runId,
				intent_id: this.opts.intentId ?? null,
				actor: this.opts.actor,
				kind: "tool",
				tool: toolLabel(toolName),
				summary: toolSummary(toolName, input),
				state: "running",
			});
			this.open.set(callId, { id, started: Date.now() });
		});
	}

	toolEnd(callId: string, toolName: string, result: unknown, isError: boolean, durationMs?: number): void {
		const open = this.open.get(callId);
		if (!open) return;
		this.open.delete(callId);
		const db = this.opts.db();
		if (!db) return;
		this.safely(() => finishActivity(db, open.id, isError ? "error" : "ok", toolOutput(toolName, result, isError), durationMs ?? Date.now() - open.started));
	}

	/** A finished message. The planner's process also records what the user typed. */
	message(message: unknown): void {
		if (this.level() !== "full") return;
		const m = messageText(message);
		if (!m) return;
		if (m.role === "user" && (this.opts.actor !== "front" || this.ignored.delete(m.text.trim()))) return;
		const t = this.target();
		if (!t) return;
		this.safely(() => {
			insertActivity(t.db, {
				run_id: t.runId,
				intent_id: this.opts.intentId ?? null,
				actor: m.role === "user" ? "user" : this.opts.actor,
				kind: "say",
				summary: "",
				detail: clip(redact(m.text), ACTIVITY_LIMITS.say),
			});
		});
	}

	/** A user message the plugin itself sends (the kickoff prompt); it is not something the user said. */
	ignoreUserText(text: string): void {
		this.ignored.add(text.trim());
	}

	/** The agent is ending: calls that did not return are marked aborted. */
	close(): void {
		const t = this.target();
		this.open.clear();
		if (!t) return;
		this.safely(() => closeOpenActivity(t.db, t.runId, this.opts.intentId ?? null));
	}
}
