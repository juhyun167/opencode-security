// Situation views rendered from the DB: security_run_overview (planner), security_get_assignment (worker),
// the wake message, and the compaction checkpoint. All are deterministic.
import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { activeAdvisories, browserAllowed, ghidraAllowed, needsInspection, ruleLine } from "../policy/policy.ts";
import type { Db } from "./db.ts";
import { listNotes } from "./ext.ts";
import { parseJson } from "./db.ts";
import { getEnforcement, getPolicy, listBlocks, type PolicyBlock } from "./policy-store.ts";
import { planOf, presentBody, presentFact, yieldedLabels } from "./present.ts";
import { intentDirName, labelOf, labelsOf, nodeLabel, seqOf, seqsOf } from "./refs.ts";
import {
	componentCounts,
	getNodeRow,
	getRun,
	getScope,
	goalsProvedBy,
	intentCounts,
	listOpenDisputes,
	listOpenRevisions,
	type FindingChanges,
	listFacts,
	listGoals,
	listIntents,
	listRuns,
	maxEventId,
	type NodeRow,
	type RunRow,
	upstreamIntents,
	severityCounts,
	similarFindings,
	truncate,
	yieldedBy,
	listContinuations,
} from "./store.ts";

type Row = Record<string, any>;

function blockLine(db: Db, b: PolicyBlock): string {
	const who = b.actor === "planner" ? "planner" : labelOf(db, b.intent_id);
	return `${who}: ${b.action} ${b.target} (${b.rule_id ?? "default deny"})${b.count > 1 ? ` x${b.count}` : ""}`;
}

/** One attempt of the user to log in through request_user_login, read from the run's events. */
export interface LoginAttempt {
	name: string;
	at: string;
	saved: boolean;
	/** Whether the page only a logged-in user can open was shown; null when no check was made. */
	logged_in: boolean | null;
	/** Why nothing was saved. */
	note?: string;
}

/** Every login attempt of the run, oldest first. */
export function loginAttempts(db: Db, runId: number): LoginAttempt[] {
	const rows = db.prepare("SELECT kind, summary, at FROM run_events WHERE run_id = ? AND kind IN ('user_login','user_login_failed','user_login_declined') ORDER BY id").all(runId) as Row[];
	const out: LoginAttempt[] = [];
	for (const r of rows) {
		const summary = String(r.summary);
		const name = /^login "([^"]+)"/.exec(summary)?.[1];
		if (!name) continue;
		const saved = r.kind === "user_login";
		const logged_in = /logged-in check passed/.test(summary) ? true : /logged-in check FAILED/.test(summary) ? false : null;
		const note = saved ? undefined : r.kind === "user_login_declined" ? "the user declined to open the window" : (/ not saved: ([^;]*)/.exec(summary)?.[1] ?? "").trim();
		out.push({ name, at: String(r.at), saved, logged_in, ...(note ? { note } : {}) });
	}
	return out;
}

/**
 * The logins the user saved in this run through request_user_login: a name counts when its latest
 * attempt that reached the save succeeded (a failed save removes the earlier file; declining and cancelling keep it).
 */
export function savedLogins(db: Db, runId: number): LoginAttempt[] {
	const latest = new Map<string, LoginAttempt>();
	// Declining and cancelling leave the saved file as it was.
	for (const a of loginAttempts(db, runId)) if (a.saved || !/^the user (declined|cancelled)/.test(a.note ?? "")) latest.set(a.name, a);
	return [...latest.values()].filter((a) => a.saved);
}

/** Names of the saved logins. */
export function savedUserLogins(db: Db, runId: number): string[] {
	return savedLogins(db, runId).map((a) => a.name);
}

const loginState = (a: LoginAttempt) => (a.logged_in === true ? "logged-in check passed" : a.logged_in === false ? "logged-in check FAILED: most likely not a logged-in session" : "not checked");

/** Policy in force, sandbox state, and refused accesses of a run, for the planner and workers. */
export function rulesOfEngagement(db: Db, runId: number, opts: { intentId?: number; recent?: number } = {}): Row {
	const pv = getPolicy(db, runId);
	const enforcement = getEnforcement(db, runId);
	const blocks = listBlocks(db, runId, opts.intentId !== undefined ? { intentId: opts.intentId } : {});
	const recent = [...blocks].sort((a, b) => (b.last_at > a.last_at ? 1 : -1)).slice(0, opts.recent ?? 8);
	return {
		policy_version: pv?.version ?? null,
		rules: pv ? pv.policy.rules.filter((r) => !r.disabled).map(ruleLine) : [],
		advisories: activeAdvisories(pv?.policy),
		...(pv && (pv.policy.rules.some((r) => r.disabled) || pv.policy.advisories_off.length)
			? { switched_off_by_user: [...pv.policy.rules.filter((r) => r.disabled).map(ruleLine), ...pv.policy.advisories_off.map((a) => `advisory: ${a}`)] }
			: {}),
		defaults: "deny every connection and request no rule allows; local file access is not restricted",
		...(needsInspection(pv?.policy)
			? {
					http_inspection:
						"on: every HTTP(S) request is checked against the http.request rules; a response whose body starts with [opencode-security policy] is opencode-security's refusal, not the target's answer. Non-HTTP protocols, WebSocket, gRPC, Java clients and TRACE do not work in this run.",
				}
			: {}),
		...(browserAllowed(pv?.policy) ? { browser: "allowed: workers have the browser tool (headless Chromium); its traffic follows these rules" } : {}),
		...(ghidraAllowed(pv?.policy) ? { ghidra: "allowed: workers have the security_ghidra_* tools; the Ghidra server runs outside the sandbox, and the tools refuse scripts, deleting and other programs of its project" } : {}),
		// The planner decides from the record whether a login exists, not from what the chat says.
		...(browserAllowed(pv?.policy) && opts.intentId === undefined
			? {
					user_logins: savedLogins(db, runId).map((a) => ({ name: a.name, saved_at: a.at, logged_in: a.logged_in === null ? "not checked" : a.logged_in })),
					// The saved logins change only through an attempt listed here.
					login_attempts: loginAttempts(db, runId)
						.slice(-6)
						.map((a) => `${a.at} "${a.name}": ${a.saved ? `saved, ${loginState(a)}` : `not saved (${a.note ?? "no reason recorded"})`}`),
				}
			: {}),
		sandbox: enforcement?.sandbox ?? "enforced",
		...(enforcement?.sandbox === "disabled" ? { sandbox_disabled_reason: enforcement.reason ?? "" } : {}),
		...(enforcement?.upstream ? { upstream_proxy: enforcement.upstream } : {}),
		refused: { total: blocks.reduce((n, b) => n + b.count, 0), recent: recent.map((b) => blockLine(db, b)) },
		...(!pv ? { note: "No approved policy yet: every network connection from bash is refused until the user approves one through security_request_policy_approval." } : {}),
	};
}

/** Text form used by the planner overview and the compaction checkpoint. */
export function renderRoeLines(db: Db, runId: number): string[] {
	const r = rulesOfEngagement(db, runId, { recent: 5 });
	const lines: string[] = [];
	const sandbox = r.sandbox === "disabled" ? `sandbox NOT enforced (the user chose to run without it: ${r.sandbox_disabled_reason})` : "sandbox enforced";
	if (r.policy_version === null) lines.push(`Rules of engagement: no approved policy yet (all connections refused) · ${sandbox}`);
	else {
		lines.push(`Rules of engagement: policy v${r.policy_version} · ${sandbox}${r.upstream_proxy ? ` · upstream proxy ${r.upstream_proxy}` : ""}`);
		for (const rule of r.rules) lines.push(`  ${rule}`);
		for (const a of r.advisories) lines.push(`  advisory (not enforced): ${a}`);
		for (const off of r.switched_off_by_user ?? []) lines.push(`  switched off by the user, not applied: ${off}`);
		if (r.http_inspection) lines.push(`  HTTP inspection ${r.http_inspection}`);
		if (r.browser) lines.push(`  browser ${r.browser}`);
		if (r.ghidra) lines.push(`  Ghidra ${r.ghidra}`);
		if (r.user_logins)
			lines.push(
				r.user_logins.length
					? `  user logins saved: ${r.user_logins
							.map((l: { name: string; saved_at: string; logged_in: boolean | string }) => `${l.name} (saved ${l.saved_at}, ${l.logged_in === true ? "logged-in check passed" : l.logged_in === false ? "logged-in check FAILED: most likely not a logged-in session" : "not checked"})`)
							.join(", ")} (workers find them in security_get_assignment)`
					: "  user logins saved: none (security_request_user_login saves one; workers cannot log in where only the user can)",
			);
		if (r.login_attempts?.length) lines.push(`  login attempts, latest last (a saved login changes only through a new one): ${r.login_attempts.join("; ")}`);
	}
	if (r.refused.total) lines.push(`Refused accesses: ${r.refused.total} · recent: ${r.refused.recent.join("; ")}`);
	return lines;
}

/**
 * Records with a contradiction the planner has not judged, with what to weigh (docs/DESIGN.md §27).
 * Shown on every wake until each is settled.
 */
export function disputeLines(db: Db, runId: number): string[] {
	const lines: string[] = [];
	for (const { target, disputes } of listOpenDisputes(db, runId)) {
		const attrs = target.kind === "finding" ? (db.prepare("SELECT severity, verification_status FROM finding_attrs WHERE node_id = ?").get(target.id) as Row) : undefined;
		const facts = disputes.map((d) => getNodeRow(db, d.fact_id)).filter((f): f is NodeRow => !!f);
		const firm = target.kind === "finding" ? attrs?.verification_status === "confirmed" : target.body.confidence === "observed";
		const weak = facts.length > 0 && facts.every((f) => f.body.confidence === "inferred");
		lines.push(
			`  ${nodeLabel(target)}${attrs ? ` [${attrs.severity}, ${attrs.verification_status}]` : ` (${target.body.confidence})`} "${truncate(target.title, 100)}" is contradicted by ${facts
				.map((f) => `${nodeLabel(f, runId)} (${f.body.confidence}) "${truncate(f.title, 100)}"`)
				.join(", ")}.`,
		);
		lines.push(
			weak && firm
				? `    The contradiction is inferred and the record was ${target.kind === "finding" ? "confirmed" : "observed"}: dispatch one re-check intent with both in parent_ids before deciding.`
				: "    Compare both with security_get_node, then security_judge_record: refuted, upheld (a failed reproduction is not a disproof: a policy refusal, a missing login, or another environment may explain it), or amended when the weakness is real but smaller.",
		);
		for (const { goal, remaining } of goalsProvedBy(db, target.id))
			lines.push(
				remaining.length
					? `    It is evidence for met ${nodeLabel(goal)} (other evidence: ${labelsOf(db, remaining).join(", ")}): when refuting, put the goal in keep_goals or reopen_goals.`
					: `    It is the only evidence for met ${nodeLabel(goal)}: refuting it reopens the goal.`,
			);
	}
	return lines.length ? ["Disputed records (settle each):", ...lines] : [];
}

/** What a proposal changes, in one line. */
function changeText(c: FindingChanges): string {
	const parts: string[] = [];
	if (c.severity) parts.push(`severity ${c.severity}`);
	if (c.category) parts.push(`category ${c.category}`);
	if (c.cwe !== undefined) parts.push(`cwe ${c.cwe ?? "none"}`);
	if (c.affected_component_ids) parts.push(`affected components ${c.affected_component_ids.map((id) => `#${id}`).join(", ")}`);
	for (const k of ["title", "description", "impact", "evidence", "verification_summary", "remediation"] as const) if (c[k]) parts.push(`${k} "${truncate(c[k]!, 80)}"`);
	return parts.join("; ");
}

/**
 * Findings with changes a later fact proposed and the planner has not decided on (docs/DESIGN.md §27).
 * Shown in every planner round until each is decided.
 */
export function revisionLines(db: Db, runId: number): string[] {
	const lines: string[] = [];
	for (const { target, revisions } of listOpenRevisions(db, runId)) {
		const attrs = db.prepare("SELECT severity, verification_status FROM finding_attrs WHERE node_id = ?").get(target.id) as Row;
		lines.push(`  ${nodeLabel(target)} [${attrs.severity}, ${attrs.verification_status}] "${truncate(target.title, 100)}":`);
		for (const r of revisions) {
			const fact = getNodeRow(db, r.fact_id);
			lines.push(`    ${labelOf(db, r.fact_id, runId)}${fact ? ` (${fact.body.confidence}) "${truncate(fact.title, 100)}"` : ""} proposes ${changeText(r.changes)}.`);
		}
	}
	return lines.length
		? [
				"Proposed changes of findings (decide each):",
				...lines,
				"  Read the finding and the fact with security_get_node, then security_judge_record: amended with accept naming the facts whose changes apply (changes overrides single fields; proposals not accepted are rejected), or upheld to keep the finding as it is.",
			]
		: [];
}

/** What the facts an intent recorded did to other records: confirmations, withdrawals, links to prior runs. */
function linkLines(db: Db, intentId: number): string[] {
	const rows = db
		.prepare(
			`SELECT e.src, e.rel, e.dst FROM edges e WHERE e.rel IN ('confirms','contradicts')
       AND e.src IN (SELECT dst FROM edges WHERE src = ? AND rel = 'yields') ORDER BY e.src, e.dst`,
		)
		.all(intentId) as Row[];
	const intent = getNodeRow(db, intentId);
	const lines: string[] = [];
	for (const r of rows) {
		const target = getNodeRow(db, r.dst);
		const fact = getNodeRow(db, r.src);
		if (!target || !fact || !intent) continue;
		const name = nodeLabel(target);
		const by = nodeLabel(fact);
		if (target.run_id !== intent.run_id) lines.push(`  ${by} ${r.rel} ${name} of run #${target.run_id} (that run's record is unchanged).`);
		else if (r.rel === "confirms") {
			const promoted = ((target.body.amendments ?? []) as Row[]).some((a) => a.field === "verification" && a.to === "confirmed" && (a.evidence_ids ?? []).includes(r.src));
			if (target.state === "dismissed") lines.push(`  ${by} confirms ${name}, which is dismissed: read both with security_get_node; if the fact holds, restore the finding (security_judge_record upheld, or security_set_finding_state reported).`);
			else if (promoted) lines.push(`  ${by} confirmed ${name}: it is now confirmed (security_judge_record amended reverts it if the evidence is thin).`);
			else if (fact.body.confidence !== "observed") lines.push(`  ${by} supports ${name} but is inferred, so the finding stays likely.`);
		} else if (target.state === "dismissed" && target.body.triage?.cause === "retracted" && (target.body.triage.refuted_by ?? []).includes(r.src))
			lines.push(`  The worker withdrew its own ${name} (${by}).`);
	}
	return lines;
}

function goalView(db: Db, g: NodeRow): Row {
	return {
		id: g.seq,
		text: g.title,
		success_criteria: g.body.success_criteria,
		state: g.state,
		...(g.body.resolution ? { resolution: presentBody(db, g).resolution } : {}),
	};
}

function intentBrief(db: Db, i: NodeRow): Row {
	const goals = seqsOf(db, (db.prepare("SELECT dst FROM edges WHERE src = ? AND rel = 'serves'").all(i.id) as Row[]).map((r) => r.dst));
	return {
		id: i.seq,
		title: i.title,
		state: i.state,
		method: i.body.method,
		priority: i.body.priority,
		goal_ids: goals,
		...(i.body.outcome ? { outcome: i.body.outcome.outcome, summary: truncate(i.body.outcome.summary, 400) } : {}),
		...(!i.body.outcome && i.body.completion?.summary ? { summary: truncate(i.body.completion.summary, 300) } : {}),
		...(i.body.completion?.diagnosis ? { failure_cause: i.body.completion.diagnosis.cause } : {}),
		...(i.state === "running" && i.body.attention ? { attention: i.body.attention.message } : {}),
		...(Array.isArray(i.body.resumes) && i.body.resumes.length ? { resumed: i.body.resumes.length } : {}),
	};
}

/** One line describing why a running worker needs attention, or "" when it does not. */
export function attentionLine(i: NodeRow): string {
	const a = i.body.attention;
	if (i.state !== "running" || !a) return "";
	return `needs attention since ${a.at}: ${a.message}${a.path ? ` (${a.path})` : ""}. Wait if the worker is plausibly still making progress; otherwise security_steer_intent with a concrete instruction (for example: stop waiting, record what you observed, and complete), or security_stop_intent if the direction is no longer useful.`;
}

export function runOverview(db: Db, runId: number, runDir?: string): Row {
	const run = getRun(db, runId);
	if (!run) throw new Error(`run #${runId} not found`);
	const intents = listIntents(db, runId);
	const by = (states: string[]) => intents.filter((i) => states.includes(i.state));
	const finished = by(["done", "blocked", "exhausted", "failed", "cancelled"])
		.sort((a, b) => (b.updated_at > a.updated_at ? 1 : -1))
		.slice(0, 10);
	const scope = getScope(db, runId);
	const prior = listRuns(db, { limit: 5 }).filter((r) => r.id !== runId);
	const hints = listNotes(db, runId).filter((n) => n.kind === "hint");
	return {
		run: { id: run.id, status: run.status, ...requestView(run.request, runDir), created_at: run.created_at, scope_confirmed_at: run.scope_confirmed_at },
		scope: scope ? { targets: scope.targets, modes: scope.modes, in_scope: scope.in_scope, out_of_scope: scope.out_of_scope, assumptions: scope.assumptions } : null,
		awaiting_confirmation: run.status === "scoping" && !run.pending_confirmation,
		...continuationView(db, runId),
		goals: listGoals(db, runId).map((g) => goalView(db, g)),
		plan: planOf(db, runId),
		// The user's directions in force (security_add_hint); security_retire_hint takes their numbers.
		...(hints.length ? { user_hints: hints.map((h) => ({ id: h.id, text: h.text })) } : {}),
		intents: {
			counts: intentCounts(db, runId),
			running: by(["running"]).map((i) => intentBrief(db, i)),
			queued: by(["queued"]).map((i) => intentBrief(db, i)),
			open: by(["open"]).map((i) => intentBrief(db, i)),
			recently_finished: finished.map((i) => intentBrief(db, i)),
		},
		recent_facts: listFacts(db, { runId, limit: 20 }).facts.map((f) => presentFact(db, f)),
		findings: { by_severity: severityCounts(db, runId) },
		components: componentCounts(db, runId),
		prior_runs: prior.map((r) => ({ id: r.id, request: truncate(r.request, 120), status: r.status, targets: r.targets, findings: r.findings })),
		rules_of_engagement: rulesOfEngagement(db, runId),
		event_cursor: maxEventId(db, runId),
	};
}

/**
 * The times the user reopened this ended run (docs/DESIGN.md §32): the latest one with its instruction,
 * and whether it still waits for security_define_run.
 */
function continuationView(db: Db, runId: number): Row {
	const all = listContinuations(db, runId);
	const last = all.at(-1);
	if (!last) return {};
	return {
		continuation: {
			times: all.length,
			at: last.at,
			message: last.message,
			previous_status: last.previous_status,
			awaiting_define_run: !last.confirmed_at,
			added_goal_ids: seqsOf(db, last.goal_ids),
		},
	};
}

/** One part of the run state as the planner reads it. `lines` is empty when the part has nothing to show. */
export interface OverviewSection {
	key: string;
	/** Name used when the section is listed as unchanged. */
	title: string;
	lines: string[];
}

const factLine = (f: Row) => `  fact #${f.id} (${f.confidence}, intent #${f.from_intent}) ${f.title}`;

/** The run state in sections, in the order the planner reads them (docs/DESIGN.md §8.4). */
export function overviewSections(db: Db, runId: number): OverviewSection[] {
	const o = runOverview(db, runId);
	const roe = renderRoeLines(db, runId);
	const intents: string[] = [];
	const c = o.intents.counts;
	intents.push(`Intents: running ${c.running} · queued ${c.queued} · open ${c.open} · done ${c.done} · blocked ${c.blocked} · exhausted ${c.exhausted} · failed ${c.failed} · cancelled ${c.cancelled}`);
	for (const i of o.intents.running) intents.push(`  running intent #${i.id} ${i.title}${i.attention ? ` · NEEDS ATTENTION: ${truncate(i.attention, 160)}` : ""}`);
	for (const i of o.intents.queued) intents.push(`  queued  intent #${i.id} ${i.title}`);
	for (const i of o.intents.open) intents.push(`  open    intent #${i.id} ${i.title}`);
	const s = o.findings.by_severity;
	return [
		{ key: "status", title: "Status", lines: [`Status: ${o.run.status}`] },
		{
			key: "continuation",
			title: "Continuation",
			lines: o.continuation
				? [`Continued by the user (${o.continuation.times}x; last from ${o.continuation.previous_status})${o.continuation.message ? `: ${truncate(o.continuation.message, 300)}` : ""}`]
				: [],
		},
		{ key: "scope", title: "Scope", lines: o.scope ? [`Scope: ${o.scope.targets.map((t: Row) => `${t.kind} ${t.locator}`).join("; ")} · modes: ${o.scope.modes.join(", ")}`] : [] },
		{ key: "roe", title: "Rules of engagement", lines: roe.filter((l) => !l.startsWith("Refused accesses:")) },
		{ key: "refused", title: "Refused accesses", lines: roe.filter((l) => l.startsWith("Refused accesses:")) },
		{ key: "goals", title: "Goals", lines: ["Goals:", ...o.goals.map((g: Row) => `  goal #${g.id} [${g.state}] ${g.text}`)] },
		{
			key: "plan",
			title: "Plan",
			lines: o.plan.length
				? ["Plan:", ...o.plan.map((p: Row) => `  ${p.ord}. [${p.status}] ${p.text}${p.intent_ids.length ? ` (${p.intent_ids.map((i: number) => `intent #${i}`).join(", ")})` : ""}`)]
				: [],
		},
		{ key: "intents", title: "Intents", lines: intents },
		{ key: FACTS_KEY, title: "Recent facts", lines: o.recent_facts.length ? ["Recent facts:", ...o.recent_facts.slice(0, MAX_WAKE_FACTS).map(factLine)] : [] },
		{ key: "findings", title: "Findings", lines: [`Findings: critical ${s.critical} · high ${s.high} · medium ${s.medium} · low ${s.low} · info ${s.info}`] },
		{ key: "disputes", title: "Disputed records", lines: disputeLines(db, runId) },
		{ key: "revisions", title: "Proposed changes of findings", lines: revisionLines(db, runId) },
	];
}

const FACTS_KEY = "facts";
const MAX_WAKE_FACTS = 10;

/** Compact line-oriented rendering of the whole run state (keeps tokens low). */
export function renderOverviewText(db: Db, runId: number): string {
	return overviewSections(db, runId)
		.flatMap((s) => s.lines)
		.join("\n");
}

/**
 * What the planner was last shown of the run state: each section's text and the newest fact. A wake
 * message repeats only the sections that differ from it (docs/DESIGN.md §8.4).
 */
export interface OverviewBaseline {
	sections: Record<string, string>;
	/** Internal id of the newest fact of the run at that time (0: none). */
	factId: number;
}

function newestFactId(db: Db, runId: number): number {
	return (listFacts(db, { runId, limit: 1 }).facts[0]?.id as number | undefined) ?? 0;
}

/** The baseline a message that shows the whole run state (renderOverviewText) leaves behind. */
export function overviewBaseline(db: Db, runId: number): OverviewBaseline {
	const sections: Record<string, string> = {};
	for (const s of overviewSections(db, runId)) if (s.key !== FACTS_KEY) sections[s.key] = s.lines.join("\n");
	return { sections, factId: newestFactId(db, runId) };
}

export interface OverviewDelta {
	text: string;
	/** The whole state was rendered (no baseline). */
	full: boolean;
	/** Keys of the sections whose text is in `text`. */
	shown: string[];
	/** What the planner has been shown once this text is delivered. */
	baseline: OverviewBaseline;
}

/**
 * The run state for a wake message. Without a baseline: all of it. With one: the sections whose text
 * differs from the baseline, the facts recorded since, and the names of the sections left out, which
 * the planner still has in the latest earlier message that shows them. The text of a message never
 * changes after it is sent, so earlier messages stay valid as the place to read those sections.
 */
export function renderOverviewDelta(db: Db, runId: number, base?: OverviewBaseline): OverviewDelta {
	const sections = overviewSections(db, runId);
	const baseline = overviewBaseline(db, runId);
	if (!base) return { text: sections.flatMap((s) => s.lines).join("\n"), full: true, shown: sections.filter((s) => s.lines.length).map((s) => s.key), baseline };
	const lines: string[] = [];
	const shown: string[] = [];
	const unchanged: string[] = [];
	for (const s of sections) {
		if (s.key === FACTS_KEY) {
			const fresh = listFacts(db, { runId, limit: 100 }).facts.filter((f) => (f.id as number) > base.factId);
			if (!fresh.length) continue;
			shown.push(s.key);
			lines.push("New facts:", ...fresh.slice(0, MAX_WAKE_FACTS).map((f) => factLine(presentFact(db, f))));
			if (fresh.length > MAX_WAKE_FACTS) lines.push(`  (+${fresh.length - MAX_WAKE_FACTS} more new facts: security_list_facts)`);
			continue;
		}
		const text = s.lines.join("\n");
		const before = base.sections[s.key] ?? "";
		if (text === before) {
			if (text) unchanged.push(s.title);
			continue;
		}
		shown.push(s.key);
		lines.push(...(s.lines.length ? s.lines : [`${s.title}: none now`]));
	}
	if (unchanged.length) lines.push(`Unchanged since the latest earlier message that shows them: ${unchanged.join(", ")}`);
	return { text: lines.join("\n"), full: false, shown, baseline };
}

/** Characters of a run's request given to the model inline; a longer one is cut and its file named. */
export const REQUEST_INLINE_MAX = 1500;
/** Characters of a request in a list of runs, where it only identifies the run. */
export const REQUEST_LIST_MAX = 300;
export const REQUEST_FILE_NAME = "request.md";

/** File that holds a run's request verbatim (written by the controller). */
export function requestFile(runDir: string): string {
	return join(runDir, REQUEST_FILE_NAME);
}

/**
 * A run's request as tools give it to the model. Short requests stay verbatim. A long one is cut only
 * when the file with the whole text exists, so the model can always reach the rest.
 */
export function requestView(request: string, runDir: string | undefined): Row {
	const text = String(request ?? "");
	if (text.length <= REQUEST_INLINE_MAX) return { request: text };
	const file = runDir ? requestFile(runDir) : "";
	if (!file || !existsSync(file)) return { request: text };
	return {
		request: truncate(text, REQUEST_INLINE_MAX),
		request_truncated: {
			total_chars: text.length,
			file,
			note: "Only the beginning of the user's request is shown. The whole text is in this file: read it when your work depends on details the scope, the goals, and the rules of engagement do not carry.",
		},
	};
}

const MAX_LISTED_ENTRIES = 30;

/** Top-level entries of a directory ("name/" for directories), or [] when it is missing or empty. */
function listEntries(dir: string): string[] {
	if (!existsSync(dir)) return [];
	try {
		return readdirSync(dir)
			.filter((n) => !n.startsWith("."))
			.sort()
			.map((n) => (statSync(join(dir, n)).isDirectory() ? `${n}/` : n));
	} catch {
		return [];
	}
}

/**
 * Artifact directories of the intents this intent builds on. Sibling intent directories share the
 * parent of artifactDir (runs/<id>/intents/<intent id>). Directories without files are omitted.
 */
export function upstreamArtifacts(db: Db, intentId: number, artifactDir: string): Row[] {
	if (!artifactDir) return [];
	const root = dirname(artifactDir);
	const out: Row[] = [];
	const self = getNodeRow(db, intentId);
	for (const id of upstreamIntents(db, intentId)) {
		const node = getNodeRow(db, id);
		// <runs>/<run>/intents/<intent>: an intent of a prior run keeps its artifacts under that run.
		if (!node) continue;
		const dir = self && node.run_id !== self.run_id ? join(dirname(dirname(root)), String(node.run_id), "intents", intentDirName(db, node)) : join(root, intentDirName(db, node));
		const entries = listEntries(dir);
		if (!entries.length) continue;
		out.push({
			intent: nodeLabel(node, self?.run_id),
			...(node && self && node.run_id !== self.run_id ? { from_run: node.run_id } : {}),
			title: node?.title ?? "",
			summary: truncate(String(node?.body.outcome?.summary ?? ""), 400),
			dir,
			entries: entries.slice(0, MAX_LISTED_ENTRIES),
			...(entries.length > MAX_LISTED_ENTRIES ? { more_entries: entries.length - MAX_LISTED_ENTRIES } : {}),
		});
	}
	return out;
}

/** Directory of the login states the user saved through request_user_login (docs/DESIGN.md §26.7). */
export function loginsDir(runDir: string): string {
	return join(runDir, "logins");
}

/** Saved user logins of the run, for workers that have the browser. */
function userLoginsField(db: Db, runId: number, artifactDir: string): Row {
	if (!artifactDir || !browserAllowed(getPolicy(db, runId)?.policy)) return {};
	const dir = loginsDir(dirname(dirname(artifactDir)));
	const files = listEntries(dir).filter((f) => f.endsWith(".json"));
	if (!files.length) return {};
	const saved = new Map(savedLogins(db, runId).map((a) => [a.name, a]));
	return {
		user_logins: files.map((f) => {
			const name = f.replace(/\.json$/, "");
			const a = saved.get(name);
			return {
				name,
				state_file: join(dir, f),
				load: `security_browser with args ["state-load", "${join(dir, f)}"]`,
				// What the window showed when the user saved it; a failed check means the state is most likely not a logged-in session.
				...(a ? { saved_at: a.at, logged_in: a.logged_in === null ? "not checked" : a.logged_in } : {}),
			};
		}),
	};
}

/** Shown with a parent from a prior run: it is a lead, not evidence for this run (docs/DESIGN.md §20). */
export const PRIOR_PARENT_NOTE =
	"Recorded by a prior run. The target may have changed since: check it again before relying on it, and record what you observe now, not this record.";

/** Whether an earlier record still stands: dismissed, disputed, or contradicted by a later fact. */
function standing(db: Db, id: number, state: string, body: Row, viewRunId: number): Row {
	const by = (db.prepare("SELECT src FROM edges WHERE dst = ? AND rel = 'contradicts' ORDER BY src").all(id) as Row[]).map((r) => r.src as number);
	const triage = body.triage ?? getNodeRow(db, id)?.body.triage;
	if (state === "dismissed")
		return {
			state: "dismissed",
			warning: `This record was dismissed${triage?.refuted_by?.length ? ` (refuted by ${labelsOf(db, triage.refuted_by, viewRunId).join(", ")})` : ""}: ${truncate(String(triage?.reason ?? ""), 200)}. Do not rely on it.`,
		};
	if (by.length) {
		const facts = labelsOf(db, by, viewRunId);
		return { contradicted_by: facts, warning: `${facts.join(", ")} contradict${facts.length === 1 ? "s" : ""} this record; read it with security_get_node before relying on this.` };
	}
	return {};
}

export function getAssignment(db: Db, intentId: number, artifactDir: string): Row {
	const intent = getNodeRow(db, intentId);
	if (!intent) throw new Error(`intent #${intentId} not found`);
	const run = getRun(db, intent.run_id) as RunRow;
	const goals = (db
		.prepare("SELECT n.seq id, n.title, json_extract(n.body, '$.success_criteria') success_criteria FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'serves'")
		.all(intentId) as Row[]);
	const parents = (db
		.prepare("SELECT n.id, n.seq, n.run_id, n.kind, n.state, n.title, n.body, n.created_at FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'derived_from'")
		.all(intentId) as Row[]).map((p) => {
		const body = parseJson<Row>(p.body, {});
		const prior = p.run_id !== intent.run_id;
		return {
			record: nodeLabel({ kind: p.kind, seq: p.seq, run_id: p.run_id }, intent.run_id),
			title: p.title,
			...standing(db, p.id, p.state, body, intent.run_id),
			detail: truncate(body.detail ?? body.description ?? "", 1500),
			evidence: truncate(body.evidence ?? "", 400),
			...(prior ? { from_run: p.run_id, recorded_at: p.created_at, note: PRIOR_PARENT_NOTE } : {}),
		};
	});
	const components = db
		.prepare("SELECT c.id, c.kind, c.name, c.natural_key FROM node_components nc JOIN components c ON c.id = nc.component_id WHERE nc.node_id = ? AND nc.role = 'target'")
		.all(intentId) as Row[];
	const prior = components.length
		? (db
				.prepare(
					`SELECT DISTINCT n.id, n.seq, n.run_id, n.kind, n.state, n.title FROM node_components nc JOIN nodes n ON n.id = nc.node_id
           WHERE nc.component_id IN (${components.map(() => "?").join(",")}) AND n.run_id <> ? AND n.kind IN ('fact','finding') AND n.state <> 'duplicate'
           ORDER BY n.id DESC LIMIT 20`,
				)
				.all(...components.map((c) => c.id), intent.run_id) as Row[]).map((p) => ({
				record: nodeLabel({ kind: p.kind, seq: p.seq, run_id: p.run_id }, intent.run_id),
				title: p.title,
				...standing(db, p.id, p.state, {}, intent.run_id),
			}))
		: [];
	const scope = getScope(db, intent.run_id);
	return {
		intent: {
			id: intent.seq,
			title: intent.title,
			objective: intent.body.objective,
			done_when: intent.body.done_when ?? "",
			rationale: intent.body.rationale,
			method: intent.body.method,
		},
		// runs/<run>/intents/<intent>: the request file lies two levels up.
		run: { id: run.id, ...requestView(run.request, artifactDir ? dirname(dirname(artifactDir)) : undefined) },
		scope: scope ? { targets: scope.targets, modes: scope.modes, in_scope: scope.in_scope, out_of_scope: scope.out_of_scope, assumptions: scope.assumptions } : null,
		rules_of_engagement: rulesOfEngagement(db, intent.run_id, { intentId }),
		goals,
		upstream: parents,
		target_components: components,
		artifact_dir: artifactDir,
		upstream_artifacts: upstreamArtifacts(db, intentId, artifactDir),
		...userLoginsField(db, intent.run_id, artifactDir),
		already_recorded: yieldedLabels(db, intentId),
		prior_runs_on_same_components: prior,
	};
}

export interface WakeChange {
	intentId: number;
}

export function renderWakeChanges(db: Db, intentIds: number[], autoStarted: number[]): string {
	const lines: string[] = [];
	for (const id of intentIds) {
		const i = getNodeRow(db, id);
		if (!i) continue;
		const name = nodeLabel(i);
		const yielded = yieldedLabels(db, id)
			.map((y) => `${y.record}${y.severity ? ` (${y.severity})` : ""}`)
			.join(", ");
		if (i.state === "running") {
			const attention = attentionLine(i);
			if (!attention) continue;
			lines.push(`- ${name} "${i.title}" is running and ${attention}`);
			lines.push(`  Recorded so far: ${yielded || "nothing"}`);
			continue;
		}
		const summary = i.body.outcome?.summary ?? i.body.completion?.summary ?? i.body.cancel?.reason ?? "(no summary)";
		lines.push(`- ${name} "${i.title}" -> ${i.state}. Worker summary: ${truncate(String(summary).replace(/\s+/g, " "), 500)}`);
		const diagnosis = i.body.completion?.diagnosis;
		if (["blocked", "exhausted", "failed"].includes(i.state) && !diagnosis)
			lines.push(`  Read security_get_worker_report for ${name} and decide: continue from where the worker stopped (security_resume_intent), change the approach, or drop the direction.`);
		if (diagnosis) {
			const infra = ["provider_stall", "provider_error", "model_error", "tool_hang"].includes(diagnosis.cause);
			lines.push(
				`  Failure cause: ${diagnosis.cause}. ${diagnosis.detail}${
					infra
						? ` This is an infrastructure failure, not a property of the intent: security_resume_intent ${name} to continue the same worker session; if resuming fails, dispatch the same direction again unchanged. Do not narrow or split the intent because of it.`
						: ` Read security_get_worker_report for ${name} and decide: continue from where the worker stopped, change the approach, or drop the direction.`
				}`,
			);
		}
		lines.push(`  Recorded: ${yielded || "nothing"}`);
		lines.push(...linkLines(db, id));
		const refused = listBlocks(db, i.run_id, { intentId: id });
		if (refused.length)
			lines.push(
				`  Refused by the policy: ${refused.slice(0, 5).map((b) => blockLine(db, b)).join("; ")}${refused.length > 5 ? ` (+${refused.length - 5} more)` : ""}. If the work needs one of these, ask the user and propose a change with security_request_policy_approval; never route around it. If the worker strayed outside the scope, direct later intents back into it.`,
			);
		for (const y of yieldedBy(db, id).filter((r) => r.kind === "finding")) {
			const similar = similarFindings(db, y.id);
			if (similar.length) lines.push(`  ${labelOf(db, y.id)} may duplicate ${labelsOf(db, similar).join(", ")}: compare with security_get_node; if they share a root cause, keep the better-evidenced finding and mark the other with security_set_finding_state (state duplicate, duplicate_of) before security_prove_goal`);
		}
		const leads = (i.body.outcome?.leads ?? []) as Row[];
		if (leads.length) {
			lines.push(`  Leads from ${name} (turn the ones worth pursuing into intents with parent_ids ["${name}"]):`);
			leads.forEach((l, n) =>
				lines.push(
					`    L${n + 1}. ${truncate(String(l.title), 160)} · evidence: ${truncate(String(l.evidence).replace(/\s+/g, " "), 200)}${l.component_ids?.length ? ` · components ${l.component_ids.map((c: number) => `#${c}`).join(", ")}` : ""}`,
				),
			);
		}
	}
	if (autoStarted.length) lines.push(`- Started from queue: ${labelsOf(db, autoStarted).join(", ")}`);
	return lines.join("\n");
}

/**
 * What an ended run came to, for the front session's closing summary: the front session is not told
 * what the planner and the workers did while the run was in progress, so it reads the outcome here.
 */
export function renderRunResult(db: Db, runId: number): string {
	const goals = listGoals(db, runId);
	const counts = intentCounts(db, runId) as Record<string, number>;
	const findings = db
		.prepare(
			"SELECT n.seq, n.title, fa.severity, fa.verification_status FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.run_id = ? AND n.kind = 'finding' AND n.state = 'reported' ORDER BY CASE fa.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, n.id",
		)
		.all(runId) as Row[];
	const MAX = 30;
	const lines = ["Goals:", ...goals.map((g) => `  ${nodeLabel(g)} [${g.state}] ${truncate(g.title, 160)}${g.body.resolution?.reason ? ` | ${truncate(String(g.body.resolution.reason), 200)}` : ""}`)];
	lines.push(findings.length ? `Findings (${findings.length}, most severe first):` : "Findings: none reported");
	for (const f of findings.slice(0, MAX)) lines.push(`  finding #${f.seq} ${f.severity} (${f.verification_status}) ${truncate(f.title, 140)}`);
	if (findings.length > MAX) lines.push(`  (+${findings.length - MAX} more in the report)`);
	const ended = ["done", "blocked", "exhausted", "failed", "cancelled"].filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`);
	lines.push(`Intents: ${ended.join(", ") || "none"}`);
	lines.push(...disputeLines(db, runId));
	lines.push(...revisionLines(db, runId));
	return lines.join("\n");
}

export function renderCheckpoint(db: Db, runId: number): string {
	const run = getRun(db, runId) as RunRow;
	const scope = getScope(db, runId);
	const goals = listGoals(db, runId);
	const plan = planOf(db, runId);
	const counts = intentCounts(db, runId);
	const intents = listIntents(db, runId);
	const recent = intents
		.filter((i) => ["done", "blocked", "exhausted", "failed", "cancelled"].includes(i.state))
		.slice(-8)
		.map((i) => `${nodeLabel(i)} ${i.state}`)
		.join(", ");
	const facts = listFacts(db, { runId, limit: 10 }).facts;
	const findings = db
		.prepare(
			"SELECT n.seq, n.title, fa.severity FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.run_id = ? AND n.state = 'reported' ORDER BY n.id",
		)
		.all(runId) as Row[];
	const lines = [
		`## Security review run #${runId} checkpoint (generated from opencode-security DB, event #${maxEventId(db, runId)})`,
		`Request (verbatim): ${run.request}`,
		`Status: ${run.status}${run.scope_confirmed_at ? ` · Scope confirmed at ${run.scope_confirmed_at}` : ""}`,
	];
	if (scope) {
		lines.push(`Scope targets: ${scope.targets.map((t) => `${t.kind} ${t.locator}`).join("; ")} · modes: ${scope.modes.join(", ")}`);
		if (scope.in_scope.length) lines.push(`In scope: ${scope.in_scope.join("; ")}`);
		if (scope.out_of_scope.length) lines.push(`Out of scope: ${scope.out_of_scope.join("; ")}`);
	}
	lines.push(...renderRoeLines(db, runId));
	lines.push("Goals (verbatim):");
	for (const g of goals) lines.push(`  ${nodeLabel(g)} [${g.state}] ${g.title} | success criteria: ${g.body.success_criteria}`);
	if (plan.length) {
		lines.push("Plan:");
		for (const s of plan) lines.push(`  ${s.ord}. [${s.status}] ${s.text}`);
	}
	lines.push(`Intents: running ${counts.running} · queued ${counts.queued} · open ${counts.open} · recent outcomes: ${recent || "none"}`);
	if (facts.length) lines.push(`Key facts: ${facts.map((f) => `${labelOf(db, f.id)} ${truncate(f.title, 80)}`).join("; ")}`);
	if (findings.length) lines.push(`Findings: ${findings.map((f) => `finding #${f.seq} ${f.severity} ${truncate(f.title, 80)}`).join("; ")}`);
	lines.push(...disputeLines(db, runId));
	lines.push(...revisionLines(db, runId));
	lines.push("The opencode-security DB is the source of truth. Call security_run_overview for current detail.");
	return lines.join("\n");
}
