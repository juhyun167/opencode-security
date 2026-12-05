// The security_* tools: the record tools (src/mcp/tools.ts) plus the control tools of the
// engine, each with the roles that may see and call it (docs/DESIGN.md §4.4). A call is served only
// for a session bound to the run, in a role and phase that has the tool.
import { z } from "zod";
import { leakedFields, leakedFieldsMessage, restoreEscapes } from "../core/input.ts";
import { type Db, transaction } from "../core/db.ts";
import { addNote, type Binding, createRequest, dismissLead, getRequest, HINT_MAX_CHARS, MAX_ACTIVE_NOTES, NOTE_MAX_CHARS, pendingRequests, retireNote, type UserRequest } from "../core/ext.ts";
import { runOverview } from "../core/overview.ts";
import { runDirOf } from "../core/paths.ts";
import { resolveRef, resolveRefs, seqOf, seqsOf } from "../core/refs.ts";
import { getLiveRun, getRun, isLive, pendingContinuation, requireLiveRun, ReviewError, type RunRow, setPendingConfirmation, truncate } from "../core/store.ts";
import { applyPolicyAnswer, draftPolicyRequest } from "../engine/approval.ts";
import { draftLoginRequest, type LoginEnv, loginConsent, loginNotice, type LoginParams } from "../engine/login.ts";
import { markApplied } from "../core/ext.ts";
import { addEvent } from "../core/store.ts";
import { browserToolDescription } from "../browser/tool.ts";
import { ROUND_ENDING_NOTE } from "../prompts.ts";
import { ghidraToolDescriptions } from "../ghidra/tool.ts";
import type { Engine } from "../engine/engine.ts";
import { MAX_RESULT_CHARS, PLANNER_TOOLS, schemaFieldNames, type ToolContext, type ToolDef, WORKER_TOOLS } from "../mcp/tools.ts";

export type Phase = "scoping" | "continuing" | "attending" | "ended";
/** Who may use a tool: "front:<phase>", "planner", or "worker". */
export type Access = `front:${Phase}` | "planner" | "worker";

export interface CallContext extends ToolContext {
	binding: Binding;
	engine: Engine;
	/** Show a request to the user and wait for the answer (terminal wrapper or opencode's form). */
	ask: (request: UserRequest) => Promise<UserRequest>;
	/** Run one browser command in this session's sandbox host. Absent where no browser is installed. */
	browser?: (args: unknown) => Promise<string>;
	/** The Ghidra tools of this session (docs/DESIGN.md §8.4). */
	ghidra?: Record<"open" | "reference" | "call" | "close", (args: Record<string, unknown>) => Promise<string>>;
	/** Probe the Ghidra server again, so an approval reads its present state. */
	refreshGhidra?: () => Promise<unknown>;
	/** The user's login window (docs/DESIGN.md §26.7). Absent where this process cannot open one. */
	login?: {
		env(run: RunRow): LoginEnv;
		/** Open the window for a login request the user agreed to; questions while it is open go through ask. */
		run(request: UserRequest, ask?: (request: UserRequest) => Promise<UserRequest>): Promise<Record<string, unknown>>;
	};
}

export interface SecTool {
	name: string;
	description: string;
	input: z.ZodRawShape;
	access: readonly Access[];
	handler: (ctx: CallContext, args: any) => unknown | Promise<unknown>;
}

const FRONT_LIVE: Access[] = ["front:scoping", "front:continuing", "front:attending"];
const FRONT_ANY: Access[] = [...FRONT_LIVE, "front:ended"];

/** The front session's phase for a run. */
export function frontPhase(db: Db, run: RunRow | undefined): Phase {
	if (!run || !isLive(run)) return "ended";
	if (run.status !== "scoping") return "attending";
	return run.scope_confirmed_at && pendingContinuation(db, run.id) ? "continuing" : "scoping";
}

export function accessOf(db: Db, b: Binding): Access {
	if (b.role === "front") return `front:${frontPhase(db, getRun(db, b.run_id))}`;
	return b.role;
}

const ACCESS: Record<string, readonly Access[]> = {
	run_overview: [...FRONT_ANY, "planner"],
	list_runs: [...FRONT_ANY, "planner"],
	get_run_overview: [...FRONT_ANY, "planner"],
	search_history: [...FRONT_ANY, "planner"],
	get_node: [...FRONT_ANY, "planner"],
	list_facts: [...FRONT_ANY, "planner"],
	list_findings: [...FRONT_ANY, "planner", "worker"],
	list_components: [...FRONT_ANY, "planner", "worker"],
	get_component: [...FRONT_ANY, "planner", "worker"],
	get_worker_report: ["front:attending", "front:ended", "planner"],
	define_run: ["front:scoping", "front:continuing"],
	update_plan: ["planner"],
	add_intents: ["planner"],
	prove_goal: ["planner"],
	abandon_goal: ["planner"],
	set_finding_state: ["planner"],
	judge_record: ["planner"],
};

const intentRef = (ctx: CallContext, value: unknown, field = "intent_id") => resolveRef(ctx.db, value, { runId: requireLiveRun(ctx.db).id, kinds: ["intent"], field });
const shown = (ctx: CallContext, r: Record<string, unknown>) => (typeof r.intent_id === "number" ? { ...r, intent_id: seqOf(ctx.db, r.intent_id) } : r);

const optionSchema = z.object({ label: z.string().describe("Display text, 1-5 words"), description: z.string().optional() });

const POLICY_DESCRIPTION =
	"Show a network policy (rules of engagement) for the live security review run to the user and ask for approval. It is the only way to allow network access for review commands. Each approval creates a new version that is enforced at once on every shell command of the review. Returns approved true with the version, or approved false with the user's feedback; called by the planner it returns pending with a request number, and a later round is told the answer.\nWrite the rules from concrete hosts, ports, and ranges in the user's request and never widen them on your own: allow the in-scope targets and anything else the review needs (for example a package registry to build or decompile the target; ask the user when unsure), and deny what the request excludes (production hosts, other subnets, other ports).\n- net.connect (host or cidr, optional ports) decides whole connections; http.request (the same plus methods and/or paths) decides single HTTP(S) requests. A matching deny wins over any allow, and what no rule allows is already denied: never add a catch-all deny (such as host \"*\"), which would also block the allowed targets.\n- In paths, * is one segment and a trailing ** is the path itself and everything below (\"/b/**\" covers /b, /b/x, /b/x/y); a user's \"/b/*\" normally means \"/b/**\". \"Only /b on a.com\" is one allow http.request rule with paths [\"/b/**\"]; \"a.com except /b\" is allow net.connect a.com plus deny http.request a.com paths [\"/b/**\"].\n- Write http.request rules only when the user limits methods or paths (\"read-only\", \"GET only\", \"stay out of /admin\"): any such rule turns on HTTP inspection for the whole run, which stops non-HTTP protocols, WebSocket, gRPC, Java clients, and TRACE for every host. Query strings, headers, and bodies cannot be restricted.\n- browser.use (effect allow, no other fields) gives workers a headless browser; its traffic follows the other rules.\n- ghidra.use (effect allow, no other fields) gives workers the Ghidra tools for static analysis of binaries, on the GhidraMCP server running on this machine; propose it only when a binary in scope has to be disassembled or decompiled.\n- Requirements the user states that rules cannot express go in advisories, in the user's words: shown to the model, not enforced. Add none of your own.\n- With request_id (front session only), present a policy request the planner drafted instead of drafting one.";

const CONTROL_TOOLS: SecTool[] = [
	{
		name: "ask_user",
		access: ["front:scoping", "front:continuing"],
		description:
			"Ask the user questions and wait for the answers: use it once to confirm the drafted scope and goals before security_define_run, with any open ambiguities in the same call (up to 4 questions). Put everything the user must see in the question text. The user may pick an option or type an answer. opencode-security records the answer as the confirmation security_define_run requires.",
		input: {
			questions: z
				.array(z.object({ question: z.string().describe("Complete question, with the draft it asks about"), header: z.string().describe("Very short label"), options: z.array(optionSchema).min(2).max(4), multiple: z.boolean().optional() }))
				.min(1)
				.max(4),
		},
		handler: async (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const questions = a.questions as Array<{ question: string; header: string; options: Array<{ label: string; description?: string }>; multiple?: boolean }>;
			const body = questions.map((q, i) => `${questions.length > 1 ? `(${i + 1}) ` : ""}${q.question}\n${q.options.map((o) => `  - ${o.label}${o.description ? `: ${o.description}` : ""}`).join("\n")}`).join("\n\n");
			const req = await ctx.ask(createRequest(ctx.db, { runId: run.id, kind: "questions", askedBy: "front", title: questions.map((q) => q.header).join(" / "), body, payload: { questions, applied: 1 } }));
			if (req.state !== "answered") throw new ReviewError(`the user did not answer (${String(req.answer?.reason ?? "no interactive client is attached")}). Nothing was confirmed; do not call security_define_run. Tell the user that the review needs their answer.`);
			const answers = (req.answer?.answers ?? []) as string[][];
			const text = questions.map((q, i) => `"${q.question}"="${answers[i]?.length ? answers[i]!.join(", ") : "Unanswered"}"`).join(", ");
			if (run.status === "scoping") setPendingConfirmation(ctx.db, run.id, { tool_call_id: `request:${req.id}`, questions, answers: text, at: new Date().toISOString() });
			return `User has answered your questions: ${text}. You can now continue with the user's answers in mind.`;
		},
	},
	{
		name: "request_policy_approval",
		access: [...FRONT_LIVE, "planner"],
		description: POLICY_DESCRIPTION,
		input: {
			rules: z
				.array(
					z.object({
						effect: z.enum(["allow", "deny"]),
						action: z.enum(["net.connect", "http.request", "browser.use", "ghidra.use"]),
						host: z.string().optional().describe("Exact name, IP address, *.domain, or *"),
						cidr: z.string().optional().describe("Address range such as 10.0.0.0/8 (instead of host)"),
						ports: z.string().optional().describe("Ports and ranges, e.g. 80,443,8000-8100; omit for all ports"),
						methods: z.array(z.string()).optional().describe('http.request: HTTP methods, e.g. ["GET","HEAD"]; omit for all'),
						paths: z.array(z.string()).optional().describe("http.request: path patterns starting with /; omit for all"),
						note: z.string().optional().describe("Where the rule comes from (e.g. the user's words)"),
					}),
				)
				.max(100)
				.optional(),
			advisories: z.array(z.string()).optional().describe("Requirements that rules cannot express"),
			reason: z.string().optional().describe("What this policy is for, or what changed and why"),
			request_id: z.number().int().positive().optional().describe("Front session: number of a pending policy request of the planner to present"),
		},
		handler: async (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			if (a.request_id !== undefined) {
				if (ctx.binding.role !== "front") throw new ReviewError("request_id is for the front session");
				const req = getRequest(ctx.db, a.request_id);
				if (!req || req.run_id !== run.id || req.kind !== "policy") throw new ReviewError(`request #${a.request_id} is not a policy request of this run`);
				if (req.state === "pending") await ctx.ask(req);
				ctx.engine.applyAnswers();
				const done = getRequest(ctx.db, req.id)!;
				return { request_id: req.id, state: done.state, approved: done.answer?.approved === true, note: "The planner is told the answer in its next round." };
			}
			if (!Array.isArray(a.rules)) throw new ReviewError("rules is required");
			if (Array.isArray(a.rules) && a.rules.some((r: { action?: string }) => r?.action === "ghidra.use")) await ctx.refreshGhidra?.();
			const req = draftPolicyRequest(ctx.db, run, a, ctx.binding.role === "planner" ? "planner" : "front");
			if (ctx.binding.role === "planner") {
				await ctx.engine.announceRequest(req);
				return { pending: true, request_id: req.id, next: "The draft is shown to the user. Do not wait: go on with work the policy in force allows. A later round is told the answer." };
			}
			await ctx.ask(req);
			const result = applyPolicyAnswer(ctx.db, req.id);
			if (result.pending) {
				return { approved: false, request_id: req.id, note: "No interactive client answered, so nothing was approved. Tell the user that the policy needs their approval (the terminal wrapper ocsec or the opencode terminal UI shows it)." };
			}
			if (result.approved && run.status === "scoping") result.next = "Call security_define_run once the scope and goals are confirmed. Shell commands now follow this policy.";
			else if (result.approved) ctx.engine.trigger({ notice: `${result.answered_by ? "Auto mode's reviewer approved, in the user's place," : "The user approved"} policy v${result.version} (requested through the front session). It is in force for every worker; tell running workers with security_steer_intent if it matters to their work.` });
			return result;
		},
	},
	{
		name: "present_request",
		access: ["front:attending"],
		description: "Show the user a pending question of the planner and record the answer; the planner is told in its next round. Use it when an [opencode-security] message names the request.",
		input: { request_id: z.number().int().positive() },
		handler: async (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const req = getRequest(ctx.db, a.request_id);
			if (!req || req.run_id !== run.id) throw new ReviewError(`request #${a.request_id} is not a request of this run. Pending: ${pendingRequests(ctx.db, run.id).map((r) => `#${r.id}`).join(", ") || "none"}`);
			if (req.kind === "policy") throw new ReviewError("this is a policy request: present it with security_request_policy_approval and request_id");
			if (req.state === "pending") await ctx.ask(req);
			// A login the user agreed to: the window opens now, and its questions are shown the same way.
			const login = getRequest(ctx.db, req.id)!;
			if (login.kind === "login" && login.state === "answered" && !login.payload.applied && loginConsent(login.answer?.choice).open && ctx.login) {
				markApplied(ctx.db, login.id);
				const params = login.payload.params as LoginParams;
				let result: Record<string, unknown>;
				try {
					result = await ctx.login.run(login, ctx.ask);
				} catch (error) {
					ctx.engine.trigger({ notice: `Your login request #${login.id} ("${params.name}") could not be carried out: ${truncate((error as Error).message, 300)}. Nothing was saved. Ask the user with security_request_user_decision how to go on.` });
					throw error;
				}
				ctx.engine.trigger({ notice: loginNotice(login.id, params, result) });
				return { request_id: login.id, ...result, note: "The planner is told the result in its next round." };
			}
			ctx.engine.applyAnswers();
			const done = getRequest(ctx.db, req.id)!;
			return { request_id: req.id, state: done.state, answer: done.answer, note: done.state === "pending" ? "No interactive client answered; the request is still pending." : "The planner is told the answer in its next round." };
		},
	},
	{
		name: "request_user_login",
		access: ["front:attending", "planner"],
		description:
			"Have the user log in to the target in a browser window when only a person can (MFA, CAPTCHA, bot protection, single sign-on). opencode-security opens the window on this machine; only the user controls it, and its traffic follows the approved rules. When the user is done, the cookies and storage are saved under name; workers see the saved login in security_get_assignment (user_logins) and load it with state-load. Needs an approved browser.use rule. The user may let the window also reach hosts no rule covers (an identity provider, CDNs) for this login only; those hosts come back as observed_hosts, and workers still cannot reach them until they are requested with security_request_policy_approval. One request per account. Called by the planner it returns pending, and a later round is told what was saved and whether the session is logged in; called by the front session it waits and returns what was saved (cookie domains and counts, never values), logged_in, observed_hosts and refused hosts.",
		input: {
			name: z.string().describe("Name for the saved login, e.g. alice or admin (letters, digits, - and _)"),
			url: z.string().describe("Page where the login starts"),
			reason: z.string().min(3).describe("Which account to log in with and what for, shown to the user"),
			check_url: z.string().optional().describe("A page only a logged-in user can open (inbox, account settings); the window opens it before saving to check the session. Without it a session that is not logged in is saved unnoticed"),
		},
		handler: async (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			if (!ctx.login) throw new ReviewError("this opencode-security process cannot open a login window");
			const planner = ctx.binding.role === "planner";
			const req = draftLoginRequest(ctx.db, run, a, planner ? "planner" : "front", ctx.login.env(run));
			if (planner) {
				await ctx.engine.announceRequest(req);
				return { pending: true, request_id: req.id, next: "The login window is offered to the user. Do not wait, and do not dispatch work that needs this login yet: a later round is told the result." };
			}
			const answered = await ctx.ask(req);
			const params = req.payload.params as LoginParams;
			if (answered.via === "auto") return { saved: false, away: true, note: String(answered.answer?.reason ?? "Nobody answered (auto mode: the user is away). A login by the user is not possible for now.") };
			if (answered.state !== "answered") return { saved: false, note: `The user did not answer (${String(answered.answer?.reason ?? "no interactive client is attached")}). Nothing was opened.` };
			if (!loginConsent(answered.answer?.choice).open) {
				addEvent(ctx.db, run.id, "user_login_declined", "user", `login "${params.name}" declined`);
				return { saved: false, note: "The user declined to open the login window. Ask what they want instead." };
			}
			const result = await ctx.login.run(answered, ctx.ask);
			if (run.status !== "scoping") ctx.engine.trigger({ notice: loginNotice(req.id, params, result, true) });
			return result;
		},
	},
	{
		name: "add_hint",
		access: ["front:attending"],
		description:
			`Record a direction of the user for the planner (what to focus on, what to leave out, priorities, how to read the request). The planner reads every active hint at the start of each round and follows it; it cannot withdraw one. Write it in the user's words, complete enough to be understood without this conversation (at most ${HINT_MAX_CHARS} characters).`,
		input: { text: z.string().min(3) },
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const id = addNote(ctx.db, run.id, "hint", "user", a.text);
			ctx.engine.trigger({ notice: `The user gave a direction (hint #${id}): ${truncate(a.text, 600)}` });
			return { hint_id: id, next: "The planner reads it in its next round, which starts now." };
		},
	},
	{
		name: "retire_hint",
		access: ["front:attending"],
		description:
			"Withdraw a direction the user gave earlier (a hint of security_add_hint), when the user says it no longer applies or replaces it. Only the user decides this: do not withdraw a hint on your own judgment. For a changed direction, withdraw the old hint and record the new one with security_add_hint.",
		input: { hint_id: z.number().int().positive(), reason: z.string().min(3).describe("What the user said, in a few words") },
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const hint = retireNote(ctx.db, run.id, a.hint_id, "hint", "user", String(a.reason));
			ctx.engine.trigger({ notice: `The user withdrew the direction hint #${hint.id} ("${truncate(hint.text, 300)}"): ${truncate(String(a.reason), 300)}. It no longer applies; work already dispatched for it may need to be stopped or steered.` });
			return { retired: hint.id, next: "The planner is told in its next round, which starts now." };
		},
	},
	{
		name: "add_note",
		access: ["planner"],
		description:
			`Record a planning judgment that later rounds must know and cannot read from the records: a direction you decided against and why, what you are waiting for, how you read a user direction. One or two sentences (at most ${NOTE_MAX_CHARS} characters). A note is not evidence. Do not write what is true of the target into a note: that is a fact, and only a worker records facts, so dispatch an intent to establish it. Later rounds see every active note, and at most ${MAX_ACTIVE_NOTES} can be active: retire notes that no longer apply, that the records contradict, or that this note replaces with retire_note_ids. Hints are the user's and cannot be retired here.`,
		input: { text: z.string().min(3).optional(), retire_note_ids: z.array(z.number().int().positive()).optional() },
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			if (!a.text && !a.retire_note_ids?.length) throw new ReviewError("give text, retire_note_ids, or both");
			// One step: when the new note is refused, the notes it was to replace stay active.
			const id = transaction(ctx.db, () => {
				for (const n of (a.retire_note_ids ?? []) as number[]) retireNote(ctx.db, run.id, n, "note", "planner");
				return a.text ? addNote(ctx.db, run.id, "note", "planner", a.text) : undefined;
			});
			return { ...(id !== undefined ? { note_id: id } : {}), ...(a.retire_note_ids?.length ? { retired: a.retire_note_ids } : {}) };
		},
	},
	{
		name: "dismiss_lead",
		access: ["planner"],
		description: "Close a lead of a finished intent that will not be pursued (out of scope, already covered, not worth it), with a reason. Leads that are neither followed up by an intent nor dismissed are shown again in every round.",
		input: { intent_id: z.number().int().positive(), lead: z.number().int().positive().describe("The lead's number: 2 for L2"), reason: z.string().min(3) },
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			dismissLead(ctx.db, run.id, intentRef(ctx, a.intent_id), a.lead, a.reason);
			return { ok: true };
		},
	},
	{
		name: "request_user_decision",
		access: ["planner"],
		description:
			"Ask the user something only they can decide (for example whether to abandon goals no reasonable direction remains for, or which of two readings of the request they mean). It only asks; nothing is done for the user, so offer no option that needs opencode-security to act (a login: security_request_user_login). You cannot wait for the answer: the question is shown to the user and a later round is told the answer. Give 2-4 options; the user may also type an answer. To ask about abandoning goals, name them in goal_ids and include an option whose label starts with \"Abandon\".",
		input: {
			question: z.string().min(10).describe("Complete question with the facts the user needs to decide"),
			options: z.array(optionSchema).min(2).max(4),
			goal_ids: z.array(z.number().int().positive()).optional().describe("Goals the question is about"),
		},
		handler: async (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const goals = resolveRefs(ctx.db, a.goal_ids, { runId: run.id, kinds: ["goal"], field: "goal_ids" }) ?? [];
			const open = pendingRequests(ctx.db, run.id).filter((r) => r.kind === "decision");
			if (open.length >= 3) throw new ReviewError(`${open.length} questions already wait for the user (${open.map((r) => `#${r.id}`).join(", ")}); do not ask more until they are answered`);
			const options = a.options as Array<{ label: string; description?: string }>;
			const req = createRequest(ctx.db, {
				runId: run.id,
				kind: "decision",
				askedBy: "planner",
				title: truncate(a.question, 100),
				body: `${a.question}\n${options.map((o) => `  - ${o.label}${o.description ? `: ${o.description}` : ""}`).join("\n")}`,
				payload: { question: a.question, options: options.map((o) => o.label), descriptions: options.map((o) => o.description ?? ""), goal_ids: goals },
			});
			await ctx.engine.announceRequest(req);
			return { pending: true, request_id: req.id, next: "The question is shown to the user. Do not wait: go on with other work, or end the round. A later round is told the answer." };
		},
	},
	{
		name: "dispatch_intents",
		access: ["planner"],
		description:
			"Start workers for open intents of the live security review run. Each intent runs in its own background worker. Only a limited number of workers run at once; the rest are queued and start automatically when a slot frees. Returns started, queued, running count, and capacity. A later round is told what the workers recorded.",
		input: { intent_ids: z.array(z.number().int().positive()).min(1).describe("Numbers of open intents to start") },
		handler: async (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			let ids: number[];
			try {
				ids = resolveRefs(ctx.db, a.intent_ids, { runId: run.id, kinds: ["intent"], field: "intent_ids" })!;
			} catch (error) {
				throw error instanceof ReviewError ? new ReviewError(`${error.message}. ${ctx.engine.openIntentsNote(run.id)}`) : error;
			}
			const r = await ctx.engine.dispatchIntents(ids);
			const nums = (v: unknown) => seqsOf(ctx.db, v as number[]);
			return {
				...r,
				started: nums(r.started),
				queued_waiting: nums(r.queued_waiting),
				newly_queued: nums(r.newly_queued),
				skipped: Object.fromEntries(Object.entries((r.skipped ?? {}) as Record<string, string>).map(([k, v]) => [String(seqOf(ctx.db, Number(k)) ?? k), v])),
			};
		},
	},
	{
		name: "stop_intent",
		access: ["planner", "front:attending"],
		description: "Cancel a queued intent or stop the worker of a running intent in the live security review run, with a reason. Use it when an intent is off scope, duplicated, or no longer needed. Results the worker already recorded are kept.",
		input: { intent_id: z.number().int().positive(), reason: z.string().min(3) },
		handler: async (ctx, a) => {
			const r = shown(ctx, await ctx.engine.stopIntent(intentRef(ctx, a.intent_id), String(a.reason)));
			if (ctx.binding.role === "front") ctx.engine.trigger({ notice: `The user stopped intent #${r.intent_id}: ${truncate(String(a.reason), 300)}. Do not dispatch the same work again unless the user asks.` });
			return r;
		},
	},
	{
		name: "steer_intent",
		access: ["planner", "front:attending"],
		description:
			"Send a message to the worker of a running intent in the live security review run, for example to stop a long wait, narrow its next step, or ask it to record what it has and complete. The worker reads the message after its current tool call finishes; a running command is not interrupted.",
		input: { intent_id: z.number().int().positive(), message: z.string().min(3) },
		handler: async (ctx, a) => shown(ctx, await ctx.engine.steerIntent(intentRef(ctx, a.intent_id), String(a.message), ctx.binding.role === "front" ? "user" : "planner")),
	},
	{
		name: "resume_intent",
		access: ["planner"],
		description:
			"Continue a failed or exhausted intent of the live security review run in its worker's session, with an instruction for the worker. The worker keeps its earlier context, so nothing it learned is lost. Use it after an infrastructure failure (model API error, timeout) or when an exhausted worker was close to done, instead of re-creating the intent from scratch. It needs a free worker slot.",
		input: { intent_id: z.number().int().positive(), message: z.string().min(3) },
		handler: async (ctx, a) => shown(ctx, await ctx.engine.resumeIntent(intentRef(ctx, a.intent_id), String(a.message))),
	},
];

CONTROL_TOOLS.push({
	name: "browser",
	access: ["worker"],
	description: browserToolDescription().replace("like your shell commands", "like your shell commands"),
	input: { args: z.array(z.string()).min(1).describe('playwright-cli arguments, e.g. ["snapshot"]') },
	handler: async (ctx, a) => {
		if (!ctx.browser) throw new ReviewError("the browser is not installed on this machine; continue with shell commands");
		return ctx.browser(a.args);
	},
});

const GHIDRA_TEXT = ghidraToolDescriptions(300);
const noGhidra = () => new ReviewError("Ghidra is not available in this session; continue without it");
CONTROL_TOOLS.push(
	{
		name: "ghidra_open",
		access: ["worker"],
		description: GHIDRA_TEXT.ghidra_open,
		input: {
			path: z.string().min(1).describe("The binary to analyze, absolute or relative to the working directory"),
			language: z.string().optional().describe("Ghidra language id for a raw image, e.g. ARM:LE:32:Cortex; omit to auto-detect"),
			compiler_spec: z.string().optional().describe("Compiler spec id, e.g. gcc or windows; omit for the language's default"),
		},
		handler: async (ctx, a) => {
			if (!ctx.ghidra) throw noGhidra();
			return ctx.ghidra.open(a);
		},
	},
	{
		name: "ghidra_reference",
		access: ["worker"],
		description: GHIDRA_TEXT.ghidra_reference,
		input: { query: z.string().describe("Task or endpoint name; empty for the list by category") },
		handler: async (ctx, a) => {
			if (!ctx.ghidra) throw noGhidra();
			return ctx.ghidra.reference(a);
		},
	},
	{
		name: "ghidra_call",
		access: ["worker"],
		description: GHIDRA_TEXT.ghidra_call,
		input: {
			endpoint: z.string().min(1).describe("Endpoint name, e.g. get_xrefs_to"),
			params: z.record(z.string(), z.any()).optional().describe('The endpoint\'s parameters, e.g. {"address": "0x101234"}'),
			program: z.string().optional().describe("Program path from security_ghidra_open; omit for the one you opened last"),
		},
		handler: async (ctx, a) => {
			if (!ctx.ghidra) throw noGhidra();
			return ctx.ghidra.call(a);
		},
	},
	{
		name: "ghidra_close",
		access: ["worker"],
		description: GHIDRA_TEXT.ghidra_close,
		input: { program: z.string().optional().describe("Program path; omit for the one you opened last") },
		handler: async (ctx, a) => {
			if (!ctx.ghidra) throw noGhidra();
			return ctx.ghidra.close(a);
		},
	},
);

/** security_abandon_goal needs the user's recorded consent: an answered request about the goal (docs/DESIGN.md §4.7). */
function withConsent(def: ToolDef): SecTool {
	return {
		name: def.name,
		access: ["planner"],
		description:
			"Mark an open goal as abandoned with a reason. Needs request_id: the number of a security_request_user_decision request about this goal that the user answered in favor of abandoning it. When the last open goal is resolved, the run completes.",
		input: { ...def.input, request_id: z.number().int().positive() },
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const req = getRequest(ctx.db, a.request_id);
			if (!req || req.run_id !== run.id || req.kind !== "decision") throw new ReviewError(`request #${a.request_id} is not a decision request of this run`);
			if (req.state !== "answered") throw new ReviewError(`request #${a.request_id} is ${req.state}; a goal is abandoned only after the user agreed`);
			const goal = resolveRef(ctx.db, a.goal_id, { runId: run.id, kinds: ["goal"], field: "goal_id" });
			const goals = (req.payload.goal_ids ?? []) as number[];
			if (!goals.includes(goal)) throw new ReviewError(`request #${a.request_id} did not ask about goal #${a.goal_id}; ask the user about this goal first`);
			const choice = String(req.answer?.choice ?? "");
			if (!/^abandon/i.test(choice.trim())) throw new ReviewError(`the user answered request #${a.request_id} with "${truncate(choice, 120)}", which does not agree to abandoning; follow the answer instead`);
			const { request_id: _r, ...rest } = a;
			return def.handler(ctx, rest);
		},
	};
}

function build(): SecTool[] {
	const byName = new Map<string, SecTool>();
	for (const def of [...PLANNER_TOOLS, ...WORKER_TOOLS]) {
		if (byName.has(def.name)) continue; // shared read tools: one definition serves every role
		if (def.name === "abandon_goal") {
			byName.set(def.name, withConsent(def));
			continue;
		}
		byName.set(def.name, { name: def.name, description: def.description, input: def.input, access: ACCESS[def.name] ?? ["worker"], handler: def.handler });
	}
	for (const t of CONTROL_TOOLS) byName.set(t.name, t);
	return [...byName.values()];
}

export const SECURITY_TOOLS: SecTool[] = build();
export const TOOL_PREFIX = "security_";

export function toolsFor(access: Access): SecTool[] {
	return SECURITY_TOOLS.filter((t) => t.access.includes(access));
}

/** Run a tool for a bound session. Returns the text for the model; throws (with the same text) when the call is refused or fails. */
export async function callTool(tool: SecTool, ctx: CallContext, rawArgs: unknown): Promise<string> {
	if (ctx.binding.ended_at) throw new Error(`opencode-security: this session's part in the review has ended; ${TOOL_PREFIX}${tool.name} was not run. Stop now.`);
	const access = accessOf(ctx.db, ctx.binding);
	if (!tool.access.includes(access)) throw new Error(`opencode-security: ${TOOL_PREFIX}${tool.name} is not available to this session now (${access.replace(":", ", ")}).`);
	const input = restoreEscapes(rawArgs ?? {});
	const leaked = leakedFields(input, schemaFieldNames(tool.input ?? {}));
	if (leaked.length) throw new Error(leakedFieldsMessage(tool.name, leaked));
	// After the run ended, the front session's read tools read that run unless another one is named.
	if (access === "front:ended" && "run_id" in tool.input && input && typeof input === "object" && (input as Record<string, unknown>).run_id === undefined) (input as Record<string, unknown>).run_id = ctx.binding.run_id;
	const parsed = z.object(tool.input).strict().safeParse(input);
	if (!parsed.success) throw new Error(`Invalid arguments for ${TOOL_PREFIX}${tool.name}: ${parsed.error.issues.map((i) => `${i.path.join(".") || "(input)"}: ${i.message}`).join("; ")}`);
	let value: unknown;
	try {
		// The front session may still read the state of its run after the run ended.
		value = access === "front:ended" && tool.name === "run_overview" ? runOverview(ctx.db, ctx.binding.run_id, runDirOf(ctx.cwd, ctx.binding.run_id)) : await tool.handler(ctx, parsed.data);
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		throw new Error(error instanceof ReviewError ? message : `opencode-security error: ${message}`);
	}
	let text = typeof value === "string" ? value : JSON.stringify(value, null, 1);
	if (text.length > MAX_RESULT_CHARS) text = `${text.slice(0, MAX_RESULT_CHARS)}\n…[truncated ${text.length - MAX_RESULT_CHARS} chars; narrow the query or page with limit/cursor]`;
	// A planner round about to be stopped is told with whatever its tools answer.
	if (ctx.binding.role === "planner" && ctx.engine.roundEndingSoon(ctx.binding.session_id)) text = `${text}\n\n${ROUND_ENDING_NOTE}`;
	return text;
}

export function liveRunOf(db: Db): RunRow | undefined {
	return getLiveRun(db);
}
