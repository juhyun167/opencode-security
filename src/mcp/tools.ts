// Role-scoped definitions of the record tools, served to the sessions by src/tools/registry.ts.
import { FINDING_TYPE_HELP, FINDING_TYPES } from "../report/types.ts";
import { join } from "node:path";
import { z } from "zod";
import { COMPONENT_KINDS, COMPONENT_RELATIONS } from "../core/components.ts";
import type { Db } from "../core/db.ts";
import { languageIssues, languageName } from "../core/language.ts";
import { getAssignment, REQUEST_LIST_MAX, requestView, runOverview } from "../core/overview.ts";
import { nodeDetail, planOf, presentFact, presentFinding, presentComponent, presentWorkerReport, searchResults } from "../core/present.ts";
import { labelOf, NODE_KINDS, type NodeKind, resolveRef, resolveRefs, seqOf, seqsOf } from "../core/refs.ts";
import {
	abandonGoal,
	addIntents,
	completeIntent,
	defineRun,
	getNodeRow,
	getRunLanguage,
	getRun,
	INTENT_METHODS,
	judgeRecord,
	listComponents,
	listFacts,
	listFindings,
	listRuns,
	proveGoal,
	recordFacts,
	reportFinding,
	setFindingState,
	requireLiveRun,
	ReviewError,
	SEVERITIES,
	summarizeRun,
	truncate,
	updatePlan,
	upsertComponents,
} from "../core/store.ts";

import { leakedFields, leakedFieldsMessage, restoreEscapes } from "../core/input.ts";

export type Role = "planner" | "worker";

/** runs/<run> under the data directory, when the server knows it. */
function runDirOf(ctx: ToolContext, runId: number): string | undefined {
	return ctx.dataDir ? join(ctx.dataDir, "runs", String(runId)) : undefined;
}

export interface ToolContext {
	db: Db;
	role: Role;
	cwd: string;
	/** Directory that holds runs/<run>/ (next to the DB); a long request is cut only when its file is there. */
	dataDir?: string;
	/** Worker only: the intent this server is bound to. */
	intentId?: number;
	artifactDir?: string;
	/** Worker only: the review's output language; human-readable fields are checked against it. */
	language?: string;
	/** Worker only: records refused so far for language problems (this server serves one worker). */
	languageRefusals?: number;
}

/** Refusals for language problems per worker; the next attempt is recorded with the problems noted. */
export const MAX_LANGUAGE_REFUSALS = 3;

/**
 * Check human-readable fields against the output language (docs/DESIGN.md §17.13). Refuses the call
 * up to MAX_LANGUAGE_REFUSALS times per worker; after that the text is recorded and the problems are
 * returned to be kept with it.
 */
function checkLanguage(ctx: ToolContext, fields: Array<[string, string | undefined]>): string[] {
	// The run's language (docs/DESIGN.md §25); runs recorded before languages were stored are not checked.
	const runId = ctx.role === "worker" ? (ctx.intentId ? getNodeRow(ctx.db, ctx.intentId)?.run_id : undefined) : (() => {
		try {
			return liveRunId(ctx);
		} catch {
			return undefined;
		}
	})();
	const language = ctx.language ?? (runId ? getRunLanguage(ctx.db, runId)?.name : undefined);
	if (!language) return [];
	// Evidence is mostly commands and output, so it only has to be free of other scripts; the other fields must be in the language.
	const problems = fields.flatMap(([where, text]) => (text ? languageIssues(text, language, where, { required: !/evidence$/.test(where) }) : []));
	if (!problems.length) return [];
	const refusals = (ctx.languageRefusals ?? 0) + 1;
	if (refusals > MAX_LANGUAGE_REFUSALS) return problems;
	ctx.languageRefusals = refusals;
	const name = languageName(language) ?? language;
	throw new ReviewError(
		[
			`Not recorded: write human-readable fields in ${name} only (refusal ${refusals} of ${MAX_LANGUAGE_REFUSALS}; after that the text is recorded as is and marked).`,
			...problems.slice(0, 8).map((p) => `- ${p}`),
			"Put commands, code, and quoted output of the target (including text in other languages) in backticks or a code block; they are not checked. Call the tool again with the corrected text.",
		].join("\n"),
	);
}

export interface ToolDef {
	name: string;
	description: string;
	input: z.ZodRawShape;
	readOnly?: boolean;
	handler: (ctx: ToolContext, args: any) => unknown;
}

/**
 * How security_report_finding's category is chosen: the selection procedure, a one-line definition of every
 * type, and the close calls. With 35 types the names alone do not decide, so the definitions sit
 * where the worker picks the value (docs/DESIGN.md §17.11).
 */
export const CATEGORY_HELP = FINDING_TYPE_HELP;

const id = () => z.number().int().positive();
const ids = (description: string) => z.array(z.number().int().positive()).optional().describe(description);
/** A record of the kind the field names, by its number in the run (docs/DESIGN.md §33). */
const num = () => z.number().int().positive();
/** A record that may be of several kinds, by kind and number: "fact #7", or "fact #7 (run #1)" for another run. */
const ref = () => z.string();
const runIdArg = z.number().int().positive().optional().describe("Read a prior run (read-only). Omit for the live run.");

function liveRunId(ctx: ToolContext): number {
	return requireLiveRun(ctx.db).id;
}

function readRunId(ctx: ToolContext, runId?: number): number {
	if (runId) {
		if (!getRun(ctx.db, runId)) throw new ReviewError(`run #${runId} not found`);
		return runId;
	}
	if (ctx.role === "worker") return workerRunId(ctx);
	return liveRunId(ctx);
}

function workerIntent(ctx: ToolContext): number {
	if (!ctx.intentId) throw new ReviewError("this worker is not bound to an intent");
	return ctx.intentId;
}

function workerRunId(ctx: ToolContext): number {
	const node = getNodeRow(ctx.db, workerIntent(ctx));
	if (!node) throw new ReviewError("bound intent not found");
	return node.run_id;
}

/** The run a record number without "(run #N)" refers to: the live run, or the worker's run. */
function homeRunId(ctx: ToolContext): number {
	return ctx.role === "worker" ? workerRunId(ctx) : liveRunId(ctx);
}

function one(ctx: ToolContext, value: unknown, kind: NodeKind, field: string, runId = homeRunId(ctx)): number {
	return resolveRef(ctx.db, value, { runId, kinds: [kind], field });
}

function many(ctx: ToolContext, values: unknown[] | undefined, kinds: readonly NodeKind[], field: string, runId = homeRunId(ctx)): number[] | undefined {
	return resolveRefs(ctx.db, values, { runId, kinds, field });
}

/** The fields of a finding a change may give (src/core/store.ts FindingChanges); give only what changes, in full. */
const findingChangeShape = {
	title: z.string().optional(),
	severity: z.enum(SEVERITIES as [string, ...string[]]).optional(),
	category: z.string().optional().describe("One of security_report_finding's categories"),
	cwe: z.string().nullable().optional().describe("null removes it"),
	affected_component_ids: z.array(z.number().int().positive()).optional().describe("The whole new list"),
	description: z.string().optional(),
	impact: z.string().optional(),
	evidence: z.string().optional(),
	verification_summary: z.string().optional(),
	remediation: z.string().optional(),
};

/** The human-readable fields of a change, for the language check. */
function changeTexts(c: Record<string, unknown> | undefined, where: string): Array<[string, string | undefined]> {
	if (!c) return [];
	return (["title", "description", "impact", "evidence", "verification_summary", "remediation"] as const).map((k) => [`${where}.${k}`, typeof c[k] === "string" ? (c[k] as string) : undefined]);
}

/** Goal decisions of security_judge_record and security_set_finding_state, as internal ids. */
function goalDecisions(ctx: ToolContext, a: { keep_goals?: unknown[]; reopen_goals?: unknown[] }) {
	return { keep_goals: many(ctx, a.keep_goals, ["goal"], "keep_goals"), reopen_goals: many(ctx, a.reopen_goals, ["goal"], "reopen_goals") };
}

/** goals_reopened and goals_kept of a result, as numbers. */
function goalNumbers(ctx: ToolContext, r: Record<string, any>): Record<string, any> {
	return {
		...r,
		...(r.goals_reopened ? { goals_reopened: seqsOf(ctx.db, r.goals_reopened) } : {}),
		...(r.goals_kept ? { goals_kept: seqsOf(ctx.db, r.goals_kept) } : {}),
	};
}

function planSteps(ctx: ToolContext, steps: Array<{ intent_ids?: unknown[] }> | undefined) {
	return steps?.map((s, i) => ({ ...s, intent_ids: many(ctx, s.intent_ids, ["intent"], `steps[${i}].intent_ids`) })) as never;
}

// ── shared read tools ───────────────────────────────────────────

const getNodeTool: ToolDef = {
	name: "get_node",
	readOnly: true,
	description:
		"Full content of one goal, intent, fact, or finding: body, evidence, state, connected edges, and linked components. Pass run_id to read a prior run (read-only).",
	input: { id: ref().describe('"fact #3", "intent #2"'), run_id: runIdArg },
	handler: (ctx, a) => nodeDetail(ctx.db, resolveRef(ctx.db, a.id, { runId: readRunId(ctx, a.run_id), kinds: NODE_KINDS, field: "id" })),
};

const listFactsTool: ToolDef = {
	name: "list_facts",
	readOnly: true,
	description:
		"Facts, newest first, 20 per page by default. Filter with q (text), intent_id, or confidence. Use before_id to page. Returns total and has_more. Pass run_id to read a prior run (read-only).",
	input: {
		q: z.string().optional(),
		intent_id: num().optional(),
		confidence: z.enum(["observed", "inferred"]).optional(),
		limit: z.number().int().min(1).max(100).optional(),
		before_id: num().optional(),
		run_id: runIdArg,
	},
	handler: (ctx, a) => {
		const runId = readRunId(ctx, a.run_id);
		const page = listFacts(ctx.db, {
			runId,
			q: a.q,
			intentId: a.intent_id === undefined ? undefined : one(ctx, a.intent_id, "intent", "intent_id", runId),
			confidence: a.confidence,
			limit: a.limit,
			beforeId: a.before_id === undefined ? undefined : one(ctx, a.before_id, "fact", "before_id", runId),
		});
		return { ...page, facts: page.facts.map((f) => presentFact(ctx.db, f)) };
	},
};

const listFindingsTool: ToolDef = {
	name: "list_findings",
	readOnly: true,
	description:
		"Findings with severity, category, CWE, verification status, and affected components, most severe first. Filter by severity, state (reported, duplicate, dismissed), or q. Pass run_id to read a prior run (read-only).",
	input: {
		severity: z.enum(SEVERITIES as [string, ...string[]]).optional(),
		state: z.enum(["reported", "duplicate", "dismissed"]).optional(),
		q: z.string().optional(),
		run_id: runIdArg,
	},
	handler: (ctx, a) => ({ findings: listFindings(ctx.db, { runId: readRunId(ctx, a.run_id), severity: a.severity, state: a.state, q: a.q }).map((f) => presentFinding(ctx.db, f)) }),
};

const listComponentsTool: ToolDef = {
	name: "list_components",
	readOnly: true,
	description:
		"Components of the target, 20 per page. Filter with q, kind (for example web.endpoint, code.function, mobile.component, binary.function), or run_id to limit to components touched by that run (defaults to the current run; pass all_runs to search every run). Page with cursor.",
	input: {
		q: z.string().optional(),
		kind: z.enum(COMPONENT_KINDS).optional(),
		run_id: runIdArg,
		all_runs: z.boolean().optional(),
		limit: z.number().int().min(1).max(100).optional(),
		cursor: z.number().int().optional(),
	},
	handler: (ctx, a) =>
		listComponents(ctx.db, { q: a.q, kind: a.kind, runId: a.all_runs ? undefined : readRunId(ctx, a.run_id), limit: a.limit, cursor: a.cursor }),
};

const getComponentTool: ToolDef = {
	name: "get_component",
	readOnly: true,
	description:
		"One component with its parent, children, related components (implemented_by, calls, depends_on, built_from, exposes) up to depth, and the facts and findings that reference it across runs.",
	input: { id: id(), depth: z.number().int().min(1).max(3).optional() },
	handler: (ctx, a) => {
		const view = (() => {
			try {
				return homeRunId(ctx);
			} catch {
				return undefined;
			}
		})();
		return presentComponent(ctx.db, a.id, a.depth ?? 1, view);
	},
};

function withCompletionNote(result: { open_goals: number }): Record<string, unknown> {
	return result.open_goals === 0
		? { ...result, note: "All goals are resolved. opencode-security now completes the run and writes the report; do not call more opencode-security tools." }
		: result;
}

// ── planner tools ───────────────────────────────────────────────

const scopeSchema = z.object({
	targets: z
		.array(
			z.object({
				kind: z.string().describe("repository, web_app, api, mobile_app, binary, host, ..."),
				locator: z.string().describe("Repository path, base URL, app package, binary path"),
				notes: z.string().optional(),
			}),
		)
		.min(1),
	modes: z.array(z.enum(["source_review", "behavioral_test", "configuration_review"])).min(1),
	in_scope: z.array(z.string()).optional(),
	out_of_scope: z.array(z.string()).optional(),
	assumptions: z.array(z.string()).optional(),
});

const planStepSchema = z.object({
	text: z.string(),
	status: z.enum(["pending", "in_progress", "done", "dropped"]).optional(),
	intent_ids: z.array(num()).optional(),
});

export const PLANNER_TOOLS: ToolDef[] = [
	{
		name: "run_overview",
		readOnly: true,
		description:
			"Current state of the live review run: status, confirmed scope, goals with state, plan steps, intents grouped by state (open, queued, running, recently finished with outcome), the 20 most recent facts, finding counts by severity, component counts, related prior runs, and the rules of engagement (approved policy rules and advisories, sandbox state, recently refused accesses). Call this at the start of scoping and whenever the wake message is not enough.",
		input: {},
		handler: (ctx) => runOverview(ctx.db, liveRunId(ctx), runDirOf(ctx, liveRunId(ctx))),
	},
	{
		name: "define_run",
		description:
			"Record the user-confirmed scope, goals, and initial plan, and move the run from scoping to active. Requires a completed security_ask_user confirmation in this run (opencode-security stores the confirmation itself) and a policy approved through security_request_policy_approval. Each goal needs text and success_criteria. May be called again only before any intent has been dispatched (it replaces the goals).",
		input: {
			scope: scopeSchema.optional(),
			goals: z.array(z.object({ text: z.string(), success_criteria: z.string() })).max(8),
			plan_steps: z.array(planStepSchema).optional(),
			language: z.string().optional().describe('English name of the language the user writes in, e.g. "Korean", "Japanese", "French"; records and reports of this run are written in it'),
		},
		handler: (ctx, a) => {
			const r = defineRun(ctx.db, liveRunId(ctx), { scope: a.scope, goals: a.goals, plan_steps: planSteps(ctx, a.plan_steps), language: a.language });
			return {
				...r,
				goal_ids: seqsOf(ctx.db, r.goal_ids),
				next: "End your turn now. opencode-security starts the execution phase with its instructions in the next message.",
			};
		},
	},
	{
		name: "update_plan",
		description:
			"Replace the plan's step list. Each step has text and status (pending, in_progress, done, dropped) and may list the intent ids that carry it out. Use it to keep dependent work in order across wakes.",
		input: { steps: z.array(planStepSchema) },
		handler: (ctx, a) => {
			updatePlan(ctx.db, liveRunId(ctx), planSteps(ctx, a.steps));
			return { plan: planOf(ctx.db, liveRunId(ctx)) };
		},
	},
	{
		name: "add_intents",
		description:
			"Create review intents in one batch. Each intent is one focused unit of work for one worker: one question or one hypothesis, not a whole chain of dependent steps. done_when is the stop condition: what must be recorded for the intent to be finished, and what the worker must leave to later intents. parent_ids name the facts, findings, or intents it builds on, from this run or a prior run ('fact #7', 'intent #2 (run #1)'); the worker can read the artifact directories of those intents. priority is 0-10. Returns ids in input order and possible_duplicates for intents that resemble open, queued, or running ones. Intents targeting a web component that the approved policy denies are rejected. Creating an intent does not start it: once this returns, call security_dispatch_intents with the returned ids.",
		input: {
			intents: z
				.array(
					z.object({
						title: z.string(),
						objective: z.string(),
						done_when: z.string().describe("Stop condition, e.g. 'decompiled sources are in the artifact directory and endpoints, the flag condition, and candidate weaknesses are recorded; do not verify candidates'"),
						rationale: z.string().optional(),
						method: z.enum(INTENT_METHODS),
						goal_ids: z.array(num()).optional().describe("Goals this intent serves"),
						component_ids: ids("Components this intent targets"),
						parent_ids: z.array(ref()).optional().describe("Facts, findings, or intents this intent builds on"),
						priority: z.number().int().min(0).max(10).optional(),
					}),
				)
				.min(1),
		},
		handler: (ctx, a) => {
			checkLanguage(
				ctx,
				(a.intents as Array<{ title?: string; objective?: string; done_when?: string }>).flatMap((x, i) => [
					[`intents[${i}].title`, x.title],
					[`intents[${i}].objective`, x.objective],
					[`intents[${i}].done_when`, x.done_when],
				]) as Array<[string, string | undefined]>,
			);
			const runId = liveRunId(ctx);
			const intents = (a.intents as Array<Record<string, any>>).map((x, i) => ({
				...x,
				goal_ids: many(ctx, x.goal_ids, ["goal"], `intents[${i}].goal_ids`, runId),
				parent_ids: many(ctx, x.parent_ids, ["fact", "finding", "intent"], `intents[${i}].parent_ids`, runId),
			}));
			const r = addIntents(ctx.db, runId, intents as never);
			return {
				ids: seqsOf(ctx.db, r.ids),
				possible_duplicates: Object.fromEntries(Object.entries(r.possible_duplicates).map(([k, v]) => [k, seqsOf(ctx.db, v)])),
			};
		},
	},
	getNodeTool,
	listFactsTool,
	listFindingsTool,
	listComponentsTool,
	getComponentTool,
	{
		name: "get_worker_report",
		readOnly: true,
		description:
			"What a worker reported for an intent: outcome, summary, follow-up suggestions, the facts and findings it recorded, and the worker session file for deeper inspection. Use it before deciding what to do with a blocked, exhausted, or failed intent.",
		input: { intent_id: num() },
		handler: (ctx, a) => {
			const node = getNodeRow(ctx.db, one(ctx, a.intent_id, "intent", "intent_id"))!;
			return presentWorkerReport(ctx.db, node.run_id, node.id);
		},
	},
	{
		name: "prove_goal",
		description:
			"Mark an open goal as met. Requires evidence_ids of recorded facts or findings ('fact #7') that directly satisfy the goal's success criteria, and a reason. Cite only what the goal rests on; disputed records are refused. Do not use on partial coverage. When the last open goal is resolved, the run completes.",
		input: { goal_id: num(), evidence_ids: z.array(ref()).min(1), reason: z.string() },
		handler: (ctx, a) =>
			withCompletionNote(proveGoal(ctx.db, liveRunId(ctx), one(ctx, a.goal_id, "goal", "goal_id"), many(ctx, a.evidence_ids, ["fact", "finding"], "evidence_ids")!, a.reason)),
	},
	{
		name: "abandon_goal",
		description:
			"Mark an open goal as abandoned with a reason. Use only after the user has agreed through security_ask_user. When the last open goal is resolved, the run completes.",
		input: { goal_id: num(), reason: z.string() },
		handler: (ctx, a) => withCompletionNote(abandonGoal(ctx.db, liveRunId(ctx), one(ctx, a.goal_id, "goal", "goal_id"), a.reason)),
	},
	{
		name: "set_finding_state",
		description:
			"Triage a finding of the live run. Workers run in parallel and may report the same weakness twice: when two findings share a root cause, keep the better-evidenced one and mark the other state=duplicate with duplicate_of (goal evidence and affected components move to the kept finding). Use state=dismissed with a reason for a finding that is not a weakness (use security_judge_record when evidence disproves it), or state=reported to restore one. keep_goals and reopen_goals work as in security_judge_record. Duplicate and dismissed findings are excluded from counts and from the report's findings section.",
		input: {
			finding_id: num(),
			state: z.enum(["reported", "duplicate", "dismissed"]),
			duplicate_of: num().optional(),
			reason: z.string(),
			keep_goals: z.array(num()).optional(),
			reopen_goals: z.array(num()).optional(),
		},
		handler: (ctx, a) => {
			const r = setFindingState(ctx.db, liveRunId(ctx), one(ctx, a.finding_id, "finding", "finding_id"), {
				state: a.state,
				duplicate_of: a.duplicate_of === undefined ? undefined : one(ctx, a.duplicate_of, "finding", "duplicate_of"),
				reason: a.reason,
				...goalDecisions(ctx, a),
			});
			return goalNumbers(ctx, { ...r, id: seqOf(ctx.db, r.id) });
		},
	},
	{
		name: "judge_record",
		description:
			"Decide on a fact or finding ('finding #2') of the live run when later evidence bears on it. refuted: evidence disproves it (the facts naming it in contradicts, plus evidence_ids); it is dismissed, and the result lists the intents built on it. upheld: the contradiction or proposed change does not hold; the record stands, and a refuted one is restored. amended (findings only): the weakness is real but differs: severity, verification_status, changes (only the fields that change, in full), accept (facts whose proposed changes apply; changes overrides them; the others are rejected). When the record is evidence for a met goal that has other evidence, list the goal in keep_goals (still met) or reopen_goals; a goal with no other evidence is reopened.",
		input: {
			node_id: ref(),
			decision: z.enum(["refuted", "upheld", "amended"]),
			reason: z.string(),
			evidence_ids: z.array(ref()).optional(),
			severity: z.enum(SEVERITIES as [string, ...string[]]).optional(),
			verification_status: z.enum(["confirmed", "likely"]).optional(),
			changes: z.object(findingChangeShape).optional(),
			accept: z.array(ref()).optional(),
			keep_goals: z.array(num()).optional(),
			reopen_goals: z.array(num()).optional(),
		},
		handler: (ctx, a) => {
			const nodeId = resolveRef(ctx.db, a.node_id, { runId: liveRunId(ctx), kinds: ["fact", "finding"], field: "node_id" });
			checkLanguage(ctx, changeTexts(a.changes, "changes"));
			const r = judgeRecord(ctx.db, liveRunId(ctx), nodeId, {
				...a,
				evidence_ids: many(ctx, a.evidence_ids, ["fact", "finding"], "evidence_ids"),
				accept: many(ctx, a.accept, ["fact"], "accept"),
				...goalDecisions(ctx, a),
			});
			const { id: _id, intents_built_on_it, records_from_those_intents, ...rest } = r;
			return goalNumbers(ctx, {
				record: labelOf(ctx.db, nodeId),
				...rest,
				...(intents_built_on_it ? { intents_built_on_it: (intents_built_on_it as Array<Record<string, any>>).map((i) => ({ id: seqOf(ctx.db, i.id), state: i.state, title: i.title })) } : {}),
				...(records_from_those_intents
					? { records_from_those_intents: (records_from_those_intents as Array<Record<string, any>>).map((x) => ({ record: labelOf(ctx.db, x.id), state: x.state, title: x.title })) }
					: {}),
			});
		},
	},
	{
		name: "list_runs",
		readOnly: true,
		description: "Prior review runs in this working directory: id, request, status, targets, goal results, and finding counts. Read-only.",
		input: { limit: z.number().int().min(1).max(50).optional(), q: z.string().optional() },
		// The request only identifies the run here; security_get_run_overview has more of it.
		handler: (ctx, a) => ({ runs: listRuns(ctx.db, { limit: a.limit, q: a.q }).map((r) => ({ ...r, request: truncate(r.request, REQUEST_LIST_MAX) })) }),
	},
	{
		name: "get_run_overview",
		readOnly: true,
		description: "Summary of one prior run: scope, goal results, intent outcomes, plan, and findings. Read-only.",
		input: { run_id: id() },
		handler: (ctx, a) => {
			const run = getRun(ctx.db, a.run_id);
			if (!run) throw new ReviewError(`run #${a.run_id} not found`);
			const o = runOverview(ctx.db, a.run_id);
			return {
				summary: { ...summarizeRun(ctx.db, run), ...requestView(run.request, runDirOf(ctx, a.run_id)) },
				scope: o.scope,
				goals: o.goals,
				plan: o.plan,
				intents: o.intents,
				findings: listFindings(ctx.db, { runId: a.run_id }).map((f) => presentFinding(ctx.db, f)),
			};
		},
	},
	{
		name: "search_history",
		readOnly: true,
		description:
			"Full-text search over facts, findings, and intents of prior runs (substring match, works for any language). Use it to reuse earlier conclusions about the same components; pass its record in parent_ids. Read-only.",
		input: {
			q: z.string().min(1),
			kinds: z.array(z.enum(["fact", "finding", "intent"])).optional(),
			run_id: z.number().int().positive().optional(),
			limit: z.number().int().min(1).max(50).optional(),
		},
		handler: (ctx, a) => {
			const live = (() => {
				try {
					return requireLiveRun(ctx.db).id;
				} catch {
					return undefined;
				}
			})();
			return { results: searchResults(ctx.db, { q: a.q, kinds: a.kinds, runId: a.run_id, excludeRunId: a.run_id ? undefined : live, limit: a.limit }, live) };
		},
	},
];

// ── worker tools ────────────────────────────────────────────────

export const WORKER_TOOLS: ToolDef[] = [
	{
		name: "get_assignment",
		readOnly: true,
		description:
			"Your intent and everything needed to do it: objective, done_when (your stop condition), method, the confirmed scope, the enforced rules of engagement (policy rules, advisories, accesses already refused for you), the goal it serves, upstream facts, upstream_artifacts (read-only directories produced by the intents yours builds on, such as decompiled sources), target components, your artifact directory, and what prior runs recorded about the same components. Call this first.",
		input: {},
		handler: (ctx) => getAssignment(ctx.db, workerIntent(ctx), ctx.artifactDir ?? ""),
	},
	{
		name: "upsert_components",
		description: `Register or update components of the target and their relations. Give each component a local ref, a kind, and a raw locator; optionally a parent (ref or id), name, and attrs. Locator formats:
- web.origin "https://host[:port]"; web.endpoint "METHOD https://host/path" (ids in paths are templated; a path-only "METHOD /path" is recorded under its web.origin parent, or under app://unspecified when the host is unknown, as in source-only reviews); web.parameter "METHOD https://host/path#query:name" (query, path, header, cookie, body)
- code.repository path or remote URL; code.file path (relative to the working directory or to a code.repository parent); code.function "path/to/file#Qualified.name"; code.dependency "npm:name@version"
- mobile.app "android:<package>" or "ios:<bundle id>"; mobile.component "android:<package>:<activity|service|receiver|provider|deeplink|extension>:<name>"
- binary.file path or "sha256:<hex>"; binary.function "path#symbol" or "path@0x<address>"
Implied parents (origin, endpoint, repository, file, app, binary) are created automatically, and the server normalizes locators. Components describe the target, not conclusions. Relations use refs or ids with rel ${COMPONENT_RELATIONS.join(", ")}. Returns a ref-to-id map.`,
		input: {
			components: z
				.array(
					z.object({
						ref: z.string(),
						kind: z.enum(COMPONENT_KINDS),
						locator: z.string(),
						name: z.string().optional(),
						attrs: z.record(z.string(), z.unknown()).optional(),
						parent: z.union([z.string(), z.number()]).optional(),
					}),
				)
				.default([]),
			relations: z
				.array(z.object({ from: z.union([z.string(), z.number()]), to: z.union([z.string(), z.number()]), rel: z.enum(COMPONENT_RELATIONS) }))
				.optional(),
		},
		handler: (ctx, a) => {
			const intentId = workerIntent(ctx);
			const node = getNodeRow(ctx.db, intentId);
			if (!node || node.state !== "running") throw new ReviewError(`${labelOf(ctx.db, intentId)} is not running`);
			return upsertComponents(ctx.db, node.run_id, `worker:${intentId}`, ctx.cwd, a.components, a.relations ?? []);
		},
	},
	listComponentsTool,
	getComponentTool,
	{ ...listFindingsTool, description: "Findings already reported in this run. Check before security_report_finding to avoid duplicates." },
	{
		name: "record_facts",
		description:
			"Record conclusions of your work for your intent, including negative results. A security weakness also needs security_report_finding; a fact does not report it. Merge related observations into one fact with a one-line title and a detail section. evidence is one line: the command or file:line plus the decisive output or code. confidence is observed (seen directly) or inferred (deduced). Link component_ids and optional artifact_paths inside your artifact directory. contradicts: earlier facts or findings your evidence shows to be false, such as 'fact #3' or 'finding #1 (run #2)' (the planner decides; your own record is withdrawn at once). confirms: numbers of existing findings you observed to hold, instead of reporting them again (an observed fact makes a likely finding confirmed). revises: when a finding's weakness stands but the finding says something wrong or incomplete, the fields to correct (only those, in full); the planner decides, your own finding changes at once. When the scope's modes include behavioral_test, name a finding in confirms only after you ran a proof of concept for it as security_report_finding describes, and list the proof of concept in artifact_paths; record support that comes from reading code as a fact without confirms. Record only new conclusions, and write as you go.",
		input: {
			facts: z
				.array(
					z.object({
						title: z.string(),
						detail: z.string().optional(),
						evidence: z.string(),
						confidence: z.enum(["observed", "inferred"]),
						component_ids: z.array(z.number().int().positive()).optional(),
						artifact_paths: z.array(z.string()).optional(),
						contradicts: z.array(ref()).optional(),
						confirms: z.array(z.union([num(), z.string()])).optional(),
						revises: z.array(z.object({ finding_id: z.union([num(), z.string()]), ...findingChangeShape })).optional(),
					}),
				)
				.min(1),
		},
		handler: (ctx, a) => {
			const issues = checkLanguage(
				ctx,
				(a.facts as Array<{ title: string; detail?: string; evidence: string; revises?: Array<Record<string, unknown>> }>).flatMap((f, i) => [
					[`facts[${i}].title`, f.title],
					[`facts[${i}].detail`, f.detail],
					[`facts[${i}].evidence`, f.evidence],
					...(f.revises ?? []).flatMap((r, j) => changeTexts(r, `facts[${i}].revises[${j}]`)),
				]) as Array<[string, string | undefined]>,
			);
			const facts = (a.facts as Array<Record<string, any>>).map((f, i) => ({
				...f,
				contradicts: many(ctx, f.contradicts, ["fact", "finding"], `facts[${i}].contradicts`),
				confirms: many(ctx, f.confirms, ["finding"], `facts[${i}].confirms`),
				revises: ((f.revises ?? []) as Array<Record<string, unknown>>).map(({ finding_id, ...changes }, j) => ({
					...changes,
					finding: many(ctx, [finding_id], ["finding"], `facts[${i}].revises[${j}].finding_id`)![0]!,
				})),
				...(issues.length ? { language_issues: issues } : {}),
			}));
			const recorded = recordFacts(ctx.db, workerIntent(ctx), facts as never);
			const result = { ...recorded, ids: seqsOf(ctx.db, recorded.ids) };
			return issues.length ? { ...result, warnings: [`Recorded with language problems after ${MAX_LANGUAGE_REFUSALS} refusals; they are marked on the record.`] } : result;
		},
	},
	{
		name: "report_finding",
		description:
			"Report a security weakness supported by evidence. In verification, when the scope's modes include behavioral_test the target can be exercised, so confirmed requires a proof of concept you ran against the unmodified target: a script or the exact commands, saved in your artifact directory and listed in artifact_paths, whose output shows the effect of the weakness itself (the other user's record returned, the injected code executed), not only a precondition (a missing check, a reflected parameter). Run it a second time to see that it reproduces, quote the decisive output in evidence, and use method behavioral_observation. A code trace alone is likely in such a run, however complete: readers act on confirmed findings without checking them again, and a traced path can stop at a guard that shows only at run time. When the modes do not include behavioral_test, confirmed means you traced the vulnerable code path end to end. In both cases, otherwise use likely and say in the summary what is missing. Always include affected_component_ids, impact, and concrete remediation. In every text field except title, put paths, endpoints, parameters, identifiers, and code in backticks; use double backticks around code that contains a backtick. Call security_list_findings first to avoid duplicates. The reply may carry warnings about the category or CWE; read them before your next finding.",
		input: {
			title: z.string(),
			severity: z.enum(SEVERITIES as [string, ...string[]]),
			category: z.enum(FINDING_TYPES as unknown as [string, ...string[]]).describe(CATEGORY_HELP),
			cwe: z.string().optional().describe(
					'CWE id of the most specific weakness that matches, such as "CWE-639": a base or variant entry, not a category or a broad class like CWE-284 or CWE-20. Deprecated entries and categories are refused. Omit it when unsure',
				),
			affected_component_ids: z.array(z.number().int().positive()).optional(),
			description: z.string(),
			impact: z.string(),
			evidence: z.string(),
			verification: z.object({
				status: z.enum(["confirmed", "likely"]),
				method: z.enum(["source_review", "behavioral_observation", "configuration_review"]),
				summary: z.string(),
			}),
			remediation: z.string(),
			references: z.array(z.string()).optional(),
			artifact_paths: z.array(z.string()).optional(),
		},
		handler: (ctx, a) => {
			const issues = checkLanguage(ctx, [
				["title", a.title],
				["description", a.description],
				["impact", a.impact],
				["evidence", a.evidence],
				["verification.summary", a.verification?.summary],
				["remediation", a.remediation],
			]);
			const reported = reportFinding(ctx.db, workerIntent(ctx), issues.length ? { ...a, language_issues: issues } : a);
			const result = { ...reported, id: seqOf(ctx.db, reported.id)! };
			return issues.length ? { ...result, warnings: [...(result.warnings ?? []), `Recorded with language problems after ${MAX_LANGUAGE_REFUSALS} refusals; they are marked on the record.`] } : result;
		},
	},
	{
		name: "complete_intent",
		description:
			"Finish your intent. Call exactly once, last, with outcome done, blocked (cannot proceed: missing access, target unavailable, dependency out of scope), or exhausted (out of time or approaches), a summary of what you did and found, and leads: directions beyond your intent or your done_when that deserve their own intent (candidate weaknesses to verify, related areas you did not examine). Give each lead a title, one line of evidence (file:line or request and response), and component ids when known. The planner turns leads into new intents. Stop after this call.",
		input: {
			outcome: z.enum(["done", "blocked", "exhausted"]),
			summary: z.string(),
			leads: z
				.array(
					z.object({
						title: z.string().describe("One hypothesis or direction, e.g. 'Currency conversion rounds in the user's favor'"),
						evidence: z.string().describe("One line: file:line or request and response that motivates the lead"),
						rationale: z.string().optional(),
						component_ids: z.array(z.number().int()).optional(),
					}),
				)
				.optional(),
		},
		handler: (ctx, a) => {
			checkLanguage(ctx, [["summary", a.summary], ...((a.leads ?? []) as Array<{ title?: string }>).map((l, i) => [`leads[${i}].title`, l.title] as [string, string | undefined])]);
			completeIntent(ctx.db, workerIntent(ctx), a);
			return { ok: true, next: "Your intent is complete. Stop now and reply with a one-paragraph summary." };
		},
	},
];

export function toolsFor(role: Role): ToolDef[] {
	return role === "planner" ? PLANNER_TOOLS : WORKER_TOOLS;
}

/** Every property name of a tool's input schema, nested objects and arrays included. */
export function schemaFieldNames(shape: z.ZodRawShape): string[] {
	const names = new Set<string>();
	const visit = (t: any): void => {
		if (!t || typeof t !== "object") return;
		if (typeof t.unwrap === "function") return visit(t.unwrap());
		if (t.element) return visit(t.element);
		if (t.shape && typeof t.shape === "object")
			for (const [k, v] of Object.entries(t.shape)) {
				names.add(k);
				visit(v);
			}
	};
	for (const [k, v] of Object.entries(shape)) {
		names.add(k);
		visit(v);
	}
	return [...names];
}

export const MAX_RESULT_CHARS = 40_000;

/** Run a tool and turn the outcome into the text the model receives. */
export function invokeTool(def: ToolDef, ctx: ToolContext, args: unknown): { text: string; isError: boolean } {
	try {
		// What the model sent is repaired and checked before any tool sees it (docs/DESIGN.md §23).
		const input = restoreEscapes(args ?? {});
		const leaked = leakedFields(input, schemaFieldNames(def.input ?? {}));
		if (leaked.length) return { text: leakedFieldsMessage(def.name, leaked), isError: true };
		const value = def.handler(ctx, input);
		let text = typeof value === "string" ? value : JSON.stringify(value, null, 1);
		if (text.length > MAX_RESULT_CHARS) text = `${text.slice(0, MAX_RESULT_CHARS)}\n…[truncated ${text.length - MAX_RESULT_CHARS} chars; narrow the query or page with limit/cursor]`;
		return { text, isError: false };
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return { text: error instanceof ReviewError ? message : `opencode-security error: ${message}`, isError: true };
	}
}
