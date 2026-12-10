// Responses of the web UI API (docs/web-ui/ARCHITECTURE.md §6). Each is built from the same store
// functions the control panel uses, and holds only the fields the page shows: rows are never sent
// as they are stored.
import { USER_WAIT_TOOLS } from "../core/activity.ts";
import { answerAsk, AskError, shownAsks } from "../core/asks.ts";
import type { Db } from "../core/db.ts";
import { blockCursor, getEnforcement, getPolicy, listBlocks, listPolicies, type PolicyBlock } from "../core/policy-store.ts";
import { allRuns, runModels, type RunUsage, runUsage, usageShares, ZERO_USAGE } from "../core/runs.ts";
import { getLiveRun, getNodeRow, getRun, getScope, intentCounts, listContinuations, listFindings, listGoals, listIntents, type RunRow, SEVERITIES, severityCounts, shownStatus, uncountedSpans, pauseReason } from "../core/store.ts";
import { idOf, seqOf, seqsOf } from "../core/refs.ts";
import { canonicalHost, describeRule, hostMatches, INSPECTION_NOTES, needsInspection, type Policy, type PolicyRule, portMatches } from "../policy/policy.ts";
import { lookupCwe } from "../report/cwe.ts";
import { familiesFromCategory, familyFromCwe, type FindingFamily, TYPE_FAMILY, typeFromCategory } from "../report/types.ts";

export class ApiError extends Error {
	readonly status: number;
	readonly code: string;
	constructor(status: number, code: string, message: string) {
		super(message);
		this.status = status;
		this.code = code;
	}
}

/** Requests waiting for the user, and those answered a moment ago, as the question window shows them (src/core/asks.ts). */
export function asks(db: Db) {
	let rows: ReturnType<typeof shownAsks>;
	try {
		rows = shownAsks(db);
	} catch {
		// records written before requests were kept in the database
		rows = [];
	}
	return { asks: rows };
}

/** The page's answer to a question. db is a connection that can write. */
export function answer(db: Db, id: number, body: unknown) {
	const b = (body ?? {}) as { choice?: unknown; feedback?: unknown };
	if (typeof b.choice !== "number") throw new ApiError(400, "bad_answer", "choice must be the number of one of the question's choices");
	if (b.feedback !== undefined && typeof b.feedback !== "string") throw new ApiError(400, "bad_answer", "feedback must be text");
	try {
		if (!answerAsk(db, id, { choice: b.choice, ...(typeof b.feedback === "string" ? { feedback: b.feedback } : {}) })) throw new ApiError(409, "already_answered", "this question was already answered");
	} catch (error) {
		if (error instanceof AskError) throw new ApiError(error.code === "missing" ? 404 : 400, "bad_answer", error.message);
		throw error;
	}
	return { ok: true };
}

const notFound = (what: string) => new ApiError(404, "not_found", `${what} does not exist in this directory's records`);

function runSummary(db: Db, r: RunRow) {
	return {
		id: r.id,
		request: r.request,
		// "paused" while paused (docs/DESIGN.md §31); the time paused is not run time.
		status: shownStatus(r),
		created_at: r.created_at,
		ended_at: r.ended_at,
		paused_at: r.paused_at ?? null,
		paused_ms: r.paused_ms ?? 0,
		// Auto mode (docs/DESIGN.md §36): requests nobody answers in time are answered automatically.
		auto: !!r.auto_mode,
		// Pauses that ended and the time before a continuation (docs/DESIGN.md §32): the timeline leaves them out.
		gaps: uncountedSpans(db, r.id),
		// The times the run was reopened with /security-review continue, with the user's instruction.
		continuations: listContinuations(db, r.id).map((c) => ({ at: c.at, message: c.message, previous_status: c.previous_status, confirmed: !!c.confirmed_at, goal_ids: seqsOf(db, c.goal_ids) })),
		end_reason: r.end_reason,
		severity: severityCounts(db, r.id),
	};
}

/** What the page needs before anything else: the directory, its runs, and which one to open. */
export function meta(db: Db | undefined, cwd: string, version: string) {
	const runs = db ? allRuns(db) : [];
	const live = db ? getLiveRun(db) : undefined;
	return {
		cwd,
		version,
		has_records: !!db,
		live_run: live?.id ?? null,
		// The live run, else the latest (ARCHITECTURE.md §3.3).
		default_run: live?.id ?? runs[0]?.id ?? null,
		read_only: true,
	};
}

export function runs(db: Db) {
	return { runs: allRuns(db).map((r) => ({ ...runSummary(db, r), usage: runUsage(db, r.id).total })) };
}

function requireRun(db: Db, runId: number): RunRow {
	return getRun(db, runId) ?? (() => { throw notFound(`run #${runId}`); })();
}

/** The state shown on every view: the run, its enforcement, and the counts beside the navigation. */
export function runStatus(db: Db, runId: number) {
	const run = requireRun(db, runId);
	const pv = getPolicy(db, runId);
	const e = getEnforcement(db, runId);
	const sev = severityCounts(db, runId);
	const ic = intentCounts(db, runId);
	const attention = (db
		.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'intent' AND state = 'running' AND json_extract(body, '$.attention') IS NOT NULL")
		.get(runId) as { c: number }).c;
	return {
		run: runSummary(db, run),
		enforcement: {
			sandbox: e?.sandbox ?? null,
			sandbox_reason: e?.sandbox === "disabled" ? (e.reason ?? null) : null,
			policy_version: pv?.version ?? null,
			http_inspection: pv ? needsInspection(pv.policy) : false,
			refused: blockCursor(db, runId).total,
		},
		counts: { running: ic.running, queued: ic.queued, attention, critical_high: sev.critical + sev.high },
		// The models the run's replies come from, for the navigation's foot (docs/web-ui/DESIGN.md §5.1).
		models: runModels(db, runId),
		// Why the run is paused, when it is: the user's pause, or the model API's failure (docs/DESIGN.md §35).
		pause: pauseReason(db, runId) ?? null,
		waiting: waitingForUser(db, runId),
	};
}

type FindingRow = Record<string, any>;

// Records are shown, linked, and addressed by their number in the run (docs/DESIGN.md §33); the
// internal ids never leave the server.
const num = (db: Db, id: number | null | undefined) => seqOf(db, id) ?? null;

function listItem(db: Db, f: FindingRow) {
	const n = getNodeRow(db, f.id as number)!;
	return {
		id: n.seq,
		title: f.title as string,
		state: f.state as string,
		severity: f.severity as string,
		category: f.category as string,
		cwe: (f.cwe as string | null) ?? null,
		verification_status: f.verification_status as string,
		verification_method: f.verification_method as string,
		from_intent: num(db, f.from_intent as number | null),
		disputed_by: seqsOf(db, f.disputed_by as number[] | undefined),
		affected: (f.affected_components as Array<{ id: number; kind: string; name: string }>).map((c) => ({ id: c.id, kind: c.kind, name: c.name })),
		created_at: n.created_at,
		updated_at: n.updated_at,
	};
}

/** Every finding of the run, set-aside ones included (the page hides them by default). */
export function findings(db: Db, runId: number) {
	requireRun(db, runId);
	const rank = (s: string) => SEVERITIES.indexOf(s as never);
	const items = ["reported", "duplicate", "dismissed"]
		.flatMap((state) => listFindings(db, { runId, state }).map((f) => listItem(db, f)))
		// Most severe first; within a severity the newest first.
		.sort((a, b) => rank(a.severity) - rank(b.severity) || b.id - a.id);
	return { run_id: runId, severity: severityCounts(db, runId), findings: items };
}

/** Finding <number> of the run. */
export function finding(db: Db, runId: number, number: number) {
	requireRun(db, runId);
	const id = idOf(db, runId, "finding", number);
	const n = id === undefined ? undefined : getNodeRow(db, id);
	if (!n || id === undefined) throw notFound(`finding #${number} of run #${runId}`);
	const attrs = db.prepare("SELECT severity, category, cwe, verification_status, verification_method FROM finding_attrs WHERE node_id = ?").get(id) as FindingRow;
	const edges = (rel: string, dir: "src" | "dst") =>
		(db.prepare(`SELECT ${dir === "src" ? "dst" : "src"} id FROM edges WHERE ${dir} = ? AND rel = ? ORDER BY 1`).all(id, rel) as Array<{ id: number }>).map((r) => r.id);
	const affected = db
		.prepare("SELECT c.id, c.kind, c.name, c.natural_key FROM node_components nc JOIN components c ON c.id = nc.component_id WHERE nc.node_id = ? AND nc.role = 'affected' ORDER BY c.id")
		.all(id) as Array<{ id: number; kind: string; name: string; natural_key: string }>;
	const b = n.body as Record<string, any>;
	const triage = b.triage as { state?: string; duplicate_of?: number | null; reason?: string; at?: string } | undefined;
	const disputes = ((b.disputes ?? []) as Array<{ fact_id: number; status: string; reason?: string }>).filter((d) => d.status === "open").map((d) => ({ fact_id: num(db, d.fact_id), reason: d.reason ?? null }));
	const str = (v: unknown) => (typeof v === "string" ? v : "");
	return {
		id: n.seq,
		run_id: n.run_id,
		title: n.title,
		state: n.state,
		severity: attrs.severity as string,
		category: attrs.category as string,
		cwe: (attrs.cwe as string | null) ?? null,
		verification: { status: attrs.verification_status as string, method: attrs.verification_method as string, summary: str(b.verification?.summary) },
		from_intent: num(db, edges("yields", "dst")[0]),
		proves_goals: seqsOf(db, edges("proves", "src")),
		affected: affected.map((c) => ({ id: c.id, kind: c.kind, name: c.name, locator: c.natural_key })),
		triage: n.state === "reported" || !triage ? null : { state: n.state, duplicate_of: num(db, triage.duplicate_of), reason: triage.reason ?? null, at: triage.at ?? null },
		disputes,
		description: str(b.description),
		impact: str(b.impact),
		evidence: str(b.evidence),
		remediation: str(b.remediation),
		references: Array.isArray(b.references) ? (b.references as unknown[]).map(String) : [],
		artifact_paths: Array.isArray(b.artifact_paths) ? (b.artifact_paths as unknown[]).map(String) : [],
		author: /^worker:\d+$/.test(n.author) ? `worker:${num(db, Number(n.author.slice(7)))}` : n.author,
		created_at: n.created_at,
		updated_at: n.updated_at,
	};
}

// ── Overview (DESIGN.md §5.4, docs/DESIGN.md §30) ─────────────────

const SEVERITY_RANK = (s: string | null | undefined) => (s ? SEVERITIES.indexOf(s as never) : 99);

/** Everything the Overview's summary shows: goals, intents for the timeline, counts, usage, and the component map. */
export function overview(db: Db, runId: number) {
	const run = requireRun(db, runId);
	const scope = getScope(db, runId);
	const intents = listIntents(db, runId).map((i) => {
		const b = i.body as Record<string, any>;
		// An intent held by a pause is shown paused, its bar ending where its worker stopped.
		const held = i.state === "queued" && !!b.hold;
		return {
			/** Internal id, for the lookups below; removed before the response. */
			iid: i.id,
			id: i.seq,
			title: i.title,
			state: held ? "paused" : i.state,
			method: (b.method as string) ?? null,
			created_at: i.created_at,
			started_at: (b.started_at as string) ?? null,
			ended_at: held ? ((b.hold.at as string) ?? null) : ((b.ended_at as string) ?? null),
			attention: !!b.attention,
			summary: typeof b.outcome?.summary === "string" ? (b.outcome.summary as string) : typeof b.completion?.summary === "string" ? (b.completion.summary as string) : null,
		};
	});
	const facts = db.prepare("SELECT created_at FROM nodes WHERE run_id = ? AND kind = 'fact' ORDER BY created_at").all(runId) as Array<{ created_at: string }>;
	const findingTimes = db
		.prepare(
			"SELECT n.id, n.created_at, fa.severity, (SELECT e.src FROM edges e WHERE e.dst = n.id AND e.rel = 'yields' LIMIT 1) intent FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.run_id = ? AND n.kind = 'finding' AND n.state = 'reported' ORDER BY n.created_at",
		)
		.all(runId) as Array<{ id: number; created_at: string; severity: string; intent: number | null }>;
	const verification = db
		.prepare("SELECT fa.verification_status s, COUNT(*) c FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.run_id = ? AND n.kind = 'finding' AND n.state = 'reported' GROUP BY 1")
		.all(runId) as Array<{ s: string; c: number }>;
	const usage = runUsage(db, runId);
	const reported = findings(db, runId).findings.filter((f) => f.state === "reported");
	const results = new Map<number, { count: number; worst: string }>();
	for (const f of findingTimes) {
		if (f.intent === null) continue;
		const r = results.get(f.intent);
		if (!r) results.set(f.intent, { count: 1, worst: f.severity });
		else {
			r.count++;
			if (SEVERITY_RANK(f.severity) < SEVERITY_RANK(r.worst)) r.worst = f.severity;
		}
	}
	const map = componentMap(db, runId, intents, reported);
	return {
		run: { ...runSummary(db, run), scope_confirmed_at: run.scope_confirmed_at ?? null },
		targets: (scope?.targets ?? []).map((t) => ({ kind: t.kind, locator: t.locator })),
		goals: listGoals(db, runId).map((g) => ({ id: g.seq, title: g.title, state: g.state })),
		intents: intents.map(({ iid, ...i }) => ({ ...i, findings: results.get(iid) ?? null })),
		facts: { total: facts.length, times: facts.map((f) => f.created_at) },
		findings: {
			severity: severityCounts(db, runId),
			times: findingTimes.map((f) => ({ id: num(db, f.id), at: f.created_at, severity: f.severity, intent: num(db, f.intent) })),
			confirmed: verification.find((v) => v.s === "confirmed")?.c ?? 0,
			likely: verification.find((v) => v.s === "likely")?.c ?? 0,
		},
		usage: usageSummary(db, runId, usage, intents),
		components: map,
		activity: activityCounts(db, runId),
		confidence: confidenceMatrix(reported),
		weakness: weaknessTypes(reported),
		// Every reported finding, worst first; the card shows three and scrolls to the rest.
		top: reported.map((f) => ({ id: f.id, title: f.title, severity: f.severity, cwe: f.cwe, verification_status: f.verification_status, disputed: f.disputed_by.length > 0 })),
		attention: attentionItems(db, runId, reported, intents),
		coverage: {
			mapped: map.nodes.length,
			examined: map.nodes.filter((n) => n.examined).length,
			with_findings: map.nodes.filter((n) => n.severity !== null).length,
		},
	};
}

/**
 * The run's tokens and cost, and where they went. Planner replies are counted as they arrive and
 * running workers after each reply (their live record), so the totals move while the run does.
 */
function usageSummary(db: Db, runId: number, usage: RunUsage, intents: Array<{ iid: number; id: number; title: string; state: string; started_at: string | null; ended_at: string | null }>) {
	const byId = new Map(intents.map((i) => [i.iid, i]));
	const shares = usageShares(db, runId).map((s) => {
		const intent = s.intent_id === null ? undefined : byId.get(s.intent_id);
		return {
			actor: s.actor,
			intent_id: s.intent_id === null ? null : (intent?.id ?? num(db, s.intent_id)),
			title: intent?.title ?? null,
			...s.usage,
			// A live record of a worker that is no longer running is its last count before it stopped.
			live: s.live && intent?.state === "running",
			updated_at: s.updated_at,
		};
	});
	const counted = new Set(shares.map((s) => s.intent_id));
	// Running workers with no reply yet: listed, at zero, so every running worker is visible.
	for (const i of intents)
		if (i.state === "running" && !counted.has(i.id))
			shares.push({ actor: "worker", intent_id: i.id, title: i.title, ...ZERO_USAGE, live: true, updated_at: null as unknown as string });
	const updated = shares.reduce<string | null>((m, s) => (s.updated_at && (!m || s.updated_at > m) ? s.updated_at : m), null);
	return {
		recorded: usage.recorded,
		total: usage.total,
		planner: usage.planner,
		front: usage.front,
		workers: usage.workers,
		shares,
		live: shares.filter((s) => s.live).length,
		updated_at: updated,
	};
}

type Reported = ReturnType<typeof findings>["findings"][number];

/**
 * Severity against how far each finding is established. A finding another record disputes is counted
 * as disputed only, whatever its verification says.
 */
function confidenceMatrix(reported: Reported[]) {
	const out = Object.fromEntries(SEVERITIES.map((s) => [s, { confirmed: 0, likely: 0, disputed: 0 }])) as Record<string, { confirmed: number; likely: number; disputed: number }>;
	for (const f of reported) {
		const col = f.disputed_by.length ? "disputed" : f.verification_status === "confirmed" ? "confirmed" : "likely";
		out[f.severity]![col]++;
	}
	return out;
}

/**
 * The family a category is counted under: its type's family, the family an earlier record named, or
 * for a free-form category the family of its first CWE that maps.
 */
function familyOf(category: string, cwes: string[]): FindingFamily {
	const type = typeFromCategory(category);
	if (type) return TYPE_FAMILY[type];
	return familiesFromCategory(category)[0] ?? cwes.map((c) => familyFromCwe(c)).find((f) => f) ?? "other";
}

/** Findings by category (with its family), and within it by CWE with the catalog's name; most findings first. */
function weaknessTypes(reported: Reported[]) {
	const groups = new Map<string, Map<string, Reported[]>>();
	for (const f of reported) {
		const g = groups.get(f.category) ?? new Map<string, Reported[]>();
		groups.set(f.category, g);
		const key = f.cwe ?? "";
		g.set(key, [...(g.get(key) ?? []), f]);
	}
	return [...groups]
		.map(([category, cwes]) => ({
			category,
			family: familyOf(category, [...cwes.keys()]),
			count: [...cwes.values()].reduce((n, l) => n + l.length, 0),
			cwes: [...cwes]
				.map(([cwe, list]) => {
					const id = Number(/^CWE-(\d+)$/.exec(cwe)?.[1]);
					return {
						cwe: cwe || null,
						name: cwe ? (lookupCwe(id)?.name ?? null) : list.length === 1 ? list[0]!.title : null,
						severities: list.map((f) => f.severity).sort((a, b) => SEVERITY_RANK(a) - SEVERITY_RANK(b)),
					};
				})
				.sort((a, b) => b.severities.length - a.severities.length || SEVERITY_RANK(a.severities[0]) - SEVERITY_RANK(b.severities[0])),
		}))
		.sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));
}

/** What the person reviewing should look at: unconfirmed serious findings, disputes, stuck workers, refusals. */
function attentionItems(db: Db, runId: number, reported: Reported[], intents: Array<{ iid: number; id: number; state: string; attention: boolean }>) {
	const items: Array<{ kind: string; tone: "red" | "yellow"; text: string; at: string; finding?: number; intent?: number }> = [];
	for (const f of reported)
		if ((f.severity === "critical" || f.severity === "high") && f.verification_status === "likely" && !f.disputed_by.length)
			items.push({ kind: "Finding", tone: "red", text: `${f.severity === "critical" ? "Critical" : "High"} finding #${f.id} is likely, not confirmed: ${f.title}`, at: f.updated_at, finding: f.id });
	for (const f of reported)
		if (f.disputed_by.length) items.push({ kind: "Finding", tone: "yellow", text: `Finding #${f.id} is disputed by fact ${f.disputed_by.map((n) => `#${n}`).join(", ")}: ${f.title}`, at: f.updated_at, finding: f.id });
	for (const i of intents) {
		if (i.state !== "running" || !i.attention) continue;
		const n = getNodeRow(db, i.iid);
		const attention = (n?.body as Record<string, any> | undefined)?.attention;
		const message = attention?.message;
		items.push({ kind: "Worker", tone: "yellow", text: `Worker #${i.id}: ${typeof message === "string" ? message : "needs attention"}`, at: typeof attention?.at === "string" ? attention.at : (n?.updated_at ?? ""), intent: i.id });
	}
	const refused = blockCursor(db, runId).total;
	if (refused) {
		const last = (db.prepare("SELECT MAX(last_at) at FROM policy_blocks WHERE run_id = ?").get(runId) as { at: string | null }).at ?? "";
		items.push({ kind: "Rules", tone: "yellow", text: `${refused} connection${refused === 1 ? " was" : "s were"} refused by the approved rules`, at: last });
	}
	// Newest first: the page shows the latest three and scrolls to the rest.
	return items.sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0));
}

/**
 * The run's components and how they connect: parent links, recorded relations, and which intents work
 * on them. Each carries the worst severity reported against it and whether a running intent targets it.
 */
function componentMap(db: Db, runId: number, intents: Array<{ iid: number; state: string }>, reported: Reported[]) {
	const titles = new Map(reported.map((f) => [idOf(db, runId, "finding", f.id)!, f.title]));
	const rows = db
		.prepare(
			`WITH RECURSIVE inrun(id) AS (
			   SELECT component_id FROM run_components WHERE run_id = ?1
			   UNION SELECT component_id FROM node_components nc JOIN nodes n ON n.id = nc.node_id WHERE n.run_id = ?1
			   UNION SELECT c.parent_id FROM components c JOIN inrun ON c.id = inrun.id WHERE c.parent_id IS NOT NULL)
			 SELECT c.id, c.kind, c.category, c.name, c.parent_id FROM components c JOIN inrun ON inrun.id = c.id ORDER BY c.id LIMIT 400`,
		)
		.all(runId) as Array<{ id: number; kind: string; category: string; name: string; parent_id: number | null }>;
	const ids = new Set(rows.map((r) => r.id));
	const links = db
		.prepare("SELECT nc.component_id c, n.id n, n.kind, n.state, nc.role, fa.severity FROM node_components nc JOIN nodes n ON n.id = nc.node_id LEFT JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.run_id = ?")
		.all(runId) as Array<{ c: number; n: number; kind: string; state: string; role: string; severity: string | null }>;
	const running = new Set(intents.filter((i) => i.state === "running").map((i) => i.iid));
	// Each component's links, gathered once (not one pass over every link per component).
	const byComponent = new Map<number, typeof links>();
	for (const l of links) {
		const list = byComponent.get(l.c);
		if (list) list.push(l);
		else byComponent.set(l.c, [l]);
	}
	const nodes = rows.map((r) => {
		const mine = byComponent.get(r.id) ?? [];
		const own = mine
			.filter((l) => l.kind === "finding" && l.state === "reported" && titles.has(l.n))
			.sort((a, b) => SEVERITY_RANK(a.severity) - SEVERITY_RANK(b.severity) || a.n - b.n)
			.filter((l, i, all) => all.findIndex((x) => x.n === l.n) === i);
		const worst = own[0];
		return {
			id: r.id,
			kind: r.kind,
			category: r.category,
			name: r.name,
			examined: mine.some((l) => l.kind === "fact" || l.kind === "finding"),
			finding: worst && titles.has(worst.n) ? { id: num(db, worst.n), title: titles.get(worst.n)!, severity: worst.severity } : null,
			// Every reported finding on this component, worst first (the tree sums them up its branches).
			findings: own.map((l) => ({ id: num(db, l.n), title: titles.get(l.n)!, severity: l.severity })),
			parent_id: r.parent_id !== null && ids.has(r.parent_id) ? r.parent_id : null,
			severity: worst?.severity ?? null,
			facts: mine.filter((l) => l.kind === "fact").length,
			intents: seqsOf(db, [...new Set(mine.filter((l) => l.kind === "intent").map((l) => l.n))]),
			active: mine.some((l) => l.kind === "intent" && running.has(l.n)),
		};
	});
	const edges = (db.prepare("SELECT src, dst, rel FROM component_edges").all() as Array<{ src: number; dst: number; rel: string }>)
		.filter((e) => ids.has(e.src) && ids.has(e.dst))
		.map((e) => ({ src: e.src, dst: e.dst, rel: e.rel }));
	return { nodes, edges };
}

/** What a request of the planner that waits for the user is shown as: the tool that asks for that kind of answer. */
const REQUEST_TOOLS: Record<string, string> = { decision: "request_user_decision", policy: "request_policy_approval", questions: "ask_user_question", login: "request_user_login" };

/**
 * What waits for the user's answer right now: open calls of the front session or a worker, and requests
 * of the planner. A planner round does not wait for its requests (its call ends at once and a later
 * round is told the answer), so they are read from the requests themselves; their ids are negative to
 * stay apart from the calls'.
 */
function waitingForUser(db: Db, runId: number) {
	type Waiting = { id: number; tool: string; actor: string; intent_id: number | null; summary: string; at: string };
	const requests: Waiting[] = [];
	const run = getRun(db, runId);
	if (run && !run.ended_at && db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'user_requests'").get())
		for (const r of db.prepare("SELECT id, kind, title, created_at FROM user_requests WHERE run_id = ? AND state = 'pending' AND asked_by = 'planner' ORDER BY id").all(runId) as Array<{
			id: number;
			kind: string;
			title: string;
			created_at: string;
		}>)
			requests.push({ id: -r.id, tool: REQUEST_TOOLS[r.kind] ?? "request_user_decision", actor: "planner", intent_id: null, summary: r.title, at: r.created_at });
	const calls: Waiting[] = [];
	if (hasActivityTable(db)) {
		const tools = USER_WAIT_TOOLS.map((t) => `'${t}'`).join(",");
		for (const w of db.prepare(`SELECT id, tool, actor, intent_id, summary, at FROM run_activity WHERE run_id = ? AND state = 'running' AND tool IN (${tools}) ORDER BY id`).all(runId) as Waiting[]) {
			// The front session presenting a policy request of the planner (request_id) is that request, already listed.
			if (w.actor !== "worker" && w.tool === "request_policy_approval" && /^request #\d+/.test(w.summary) && requests.some((r) => r.tool === w.tool)) continue;
			calls.push({ id: w.id, tool: w.tool, actor: w.actor, intent_id: num(db, w.intent_id), summary: w.summary, at: w.at });
		}
	}
	return [...calls, ...requests].sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
}

function hasActivityTable(db: Db): boolean {
	return !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'run_activity'").get();
}

function activityCounts(db: Db, runId: number) {
	if (!hasActivityTable(db)) return { recorded: false, commands: 0, running: 0, errors: 0 };
	const r = db
		.prepare("SELECT COUNT(*) total, SUM(kind = 'tool') commands, SUM(state = 'running') running, SUM(state = 'error') errors FROM run_activity WHERE run_id = ?")
		.get(runId) as { total: number; commands: number | null; running: number | null; errors: number | null };
	return { recorded: r.total > 0, commands: r.commands ?? 0, running: r.running ?? 0, errors: r.errors ?? 0 };
}

// ── Activity ──────────────────────────────────────────────────────

/** What a finding card in the conversation shows. */
/** Briefs of the given findings, by internal id; read in chunks, as SQLite limits the number of parameters. */
function findingBriefs(db: Db, ids: number[]) {
	const out = new Map<number, { id: number | null; title: string; state: string; severity: string; cwe: string | null; verification_status: string }>();
	for (let k = 0; k < ids.length; k += 500) {
		const chunk = ids.slice(k, k + 500);
		const rows = db
			.prepare(`SELECT n.id, n.title, n.state, fa.severity, fa.cwe, fa.verification_status FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.id IN (${chunk.map(() => "?").join(",")})`)
			.all(...chunk) as Array<{ id: number; title: string; state: string; severity: string; cwe: string | null; verification_status: string }>;
		for (const r of rows) out.set(r.id, { id: num(db, r.id), title: r.title, state: r.state, severity: r.severity, cwe: r.cwe, verification_status: r.verification_status });
	}
	return out;
}

/** Events the conversation leaves out: intent_outcome repeats the intent_state that follows it. */
const HIDDEN_EVENTS = ["intent_outcome"];
const ACTIVITY_PAGE = 300;

type ActivityQuery = { since?: string | null; before?: string | null };

function eventActor(actor: string): { actor: string; intent: number | null } {
	const m = /^worker:(\d+)$/.exec(actor);
	if (m) return { actor: "worker", intent: Number(m[1]) };
	return { actor: ["planner", "user"].includes(actor) ? actor : "system", intent: null };
}

/**
 * The run's conversation: activity rows and run events in time order. Without a cursor, the latest
 * page; with before=<at>|<src>|<id>, the page before that item; with since=<rev>.<event id>, what was
 * added or changed after those (a changed activity row comes again, with the same key).
 */
export function activity(db: Db, runId: number, q: ActivityQuery) {
	requireRun(db, runId);
	const table = hasActivityTable(db);
	const hidden = HIDDEN_EVENTS.map((k) => `'${k}'`).join(",");
	const act = table
		? "SELECT 'a' src, id, at, rev, intent_id, actor, kind, tool, summary, detail, state, ended_at, duration_ms, NULL node_id FROM run_activity WHERE run_id = ?1"
		: "SELECT 'a' src, 0 id, '' at, 0 rev, NULL intent_id, '' actor, '' kind, NULL tool, '' summary, NULL detail, NULL state, NULL ended_at, NULL duration_ms, NULL node_id WHERE 0";
	const evt = `SELECT 'e' src, id, at, 0 rev, NULL intent_id, actor, kind, NULL tool, summary, NULL detail, NULL state, NULL ended_at, NULL duration_ms, node_id FROM run_events WHERE run_id = ?1 AND kind NOT IN (${hidden})`;
	let rows: Array<Record<string, any>>;
	let more = false;
	if (q.since) {
		const m = /^(\d+)\.(\d+)$/.exec(q.since);
		if (!m) throw new ApiError(400, "cursor", "since must be <rev>.<event id>");
		const a = table ? (db.prepare(`${act} AND rev > ?2 ORDER BY id`).all(runId, Number(m[1])) as Array<Record<string, any>>) : [];
		const e = db.prepare(`${evt} AND id > ?2 ORDER BY id`).all(runId, Number(m[2])) as Array<Record<string, any>>;
		rows = [...a, ...e];
	} else {
		let where = "";
		const args: unknown[] = [runId];
		if (q.before) {
			const m = /^([0-9T:.Z-]+)\|([ae])\|(\d+)$/.exec(q.before);
			if (!m) throw new ApiError(400, "cursor", "before must be <at>|<a or e>|<id>");
			where = "WHERE (at, src, id) < (?2, ?3, ?4)";
			args.push(m[1], m[2], Number(m[3]));
		}
		rows = db.prepare(`SELECT * FROM (${act} UNION ALL ${evt}) ${where} ORDER BY at DESC, src DESC, id DESC LIMIT ${ACTIVITY_PAGE + 1}`).all(...(args as never[])) as Array<Record<string, any>>;
		more = rows.length > ACTIVITY_PAGE;
		rows = rows.slice(0, ACTIVITY_PAGE);
	}
	// The findings that finding_reported events point to, read in one query.
	const reportedIds = [...new Set(rows.filter((r) => r.src === "e" && r.kind === "finding_reported" && r.node_id).map((r) => r.node_id as number))];
	const briefs = findingBriefs(db, reportedIds);
	const items = rows
		.map((r) => {
			const isEvent = r.src === "e";
			const who = isEvent ? eventActor(r.actor as string) : { actor: r.actor as string, intent: (r.intent_id as number | null) ?? null };
			const intent = who.intent ?? (isEvent && String(r.kind).startsWith("intent_") ? ((r.node_id as number | null) ?? null) : null);
			return {
				key: `${r.src}${r.id}`,
				source: isEvent ? ("event" as const) : ("activity" as const),
				id: r.id as number,
				at: r.at as string,
				actor: who.actor,
				intent_id: num(db, intent),
				kind: r.kind as string,
				tool: (r.tool as string | null) ?? null,
				summary: r.summary as string,
				detail: (r.detail as string | null) ?? null,
				state: (r.state as string | null) ?? null,
				ended_at: (r.ended_at as string | null) ?? null,
				duration_ms: (r.duration_ms as number | null) ?? null,
				node_id: num(db, r.node_id as number | null),
				finding: isEvent && r.kind === "finding_reported" && r.node_id ? (briefs.get(r.node_id as number) ?? null) : null,
			};
		})
		.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.key < b.key ? -1 : 1));
	const rev = table ? (db.prepare("SELECT COALESCE(MAX(rev), 0) m FROM run_activity").get() as { m: number }).m : 0;
	const event = (db.prepare("SELECT COALESCE(MAX(id), 0) m FROM run_events WHERE run_id = ?").get(runId) as { m: number }).m;
	return { run_id: runId, recorded: table && activityCounts(db, runId).recorded, items, more, cursor: `${rev}.${event}` };
}

// ── constraints (docs/web-ui/DESIGN.md §5.6) ────────────────────────────

type RuleKey = Pick<PolicyRule, "effect" | "action" | "host" | "cidr" | "ports" | "methods" | "paths">;
const ruleKey = (r: RuleKey) => JSON.stringify([r.effect, r.action, r.host ?? null, r.cidr ?? null, r.ports ?? null, r.methods ?? null, r.paths ?? null]);

/** What changed from one policy version to the next, in words a reviewer reads. */
function versionChanges(previous: Policy | undefined, next: Policy): string[] {
	if (!previous) return [`First policy: ${plural(next.rules.length, "rule")}, ${plural(next.advisories.length, "advisory", "advisories")}`];
	const before = new Map(previous.rules.map((r) => [ruleKey(r), r]));
	const after = new Map(next.rules.map((r) => [ruleKey(r), r]));
	const out: string[] = [];
	for (const [k, r] of after) {
		const old = before.get(k);
		if (!old) out.push(`Added ${r.id}: ${r.effect} ${describeRule(r)}`);
		else if (!!old.disabled !== !!r.disabled) out.push(`${r.id} switched ${r.disabled ? "off" : "on"}`);
	}
	for (const [k, r] of before) if (!after.has(k)) out.push(`Removed ${r.id}: ${r.effect} ${describeRule(r)}`);
	for (const a of next.advisories) if (!previous.advisories.includes(a)) out.push(`Advisory added: ${a}`);
	for (const a of previous.advisories) if (!next.advisories.includes(a)) out.push(`Advisory removed: ${a}`);
	for (const a of next.advisories)
		if (previous.advisories.includes(a) && previous.advisories_off.includes(a) !== next.advisories_off.includes(a))
			out.push(`Advisory switched ${next.advisories_off.includes(a) ? "off" : "on"}: ${a}`);
	return out.length ? out : ["No change in the rules"];
}

function plural(n: number, one: string, many = `${one}s`): string {
	return `${n} ${n === 1 ? one : many}`;
}

/** A refused target split into its parts: "host:port" or "METHOD host:port/path". */
function parseTarget(action: string, target: string): { method?: string; host?: string; port?: number; path?: string } {
	const m = /^(?:([A-Z]+) )?(\[[^\]]+\]|[^:/\s]+)(?::(\d+))?(\/\S*)?$/.exec(target);
	if (!m || action === "sandbox" || action === "browser.use" || action === "ghidra.use") return {};
	return { ...(m[1] ? { method: m[1] } : {}), host: m[2]!.replace(/^\[|\]$/g, ""), ...(m[3] ? { port: Number(m[3]) } : {}), ...(m[4] ? { path: m[4] } : {}) };
}

function intentTitles(db: Db, runId: number): Map<number, string> {
	return new Map((db.prepare("SELECT id, title FROM nodes WHERE run_id = ? AND kind = 'intent'").all(runId) as Array<{ id: number; title: string }>).map((r) => [r.id, r.title]));
}

function blockBrief(db: Db, b: PolicyBlock, titles: Map<number, string>) {
	return {
		id: b.id,
		actor: b.actor,
		intent: b.intent_id ? { id: num(db, b.intent_id), title: titles.get(b.intent_id) ?? "" } : null,
		action: b.action,
		target: b.target,
		rule_id: b.rule_id,
		policy_version: b.policy_version,
		reason: b.reason,
		first_at: b.first_at,
		last_at: b.last_at,
		count: b.count,
	};
}

/** The rules of engagement of a run, and every request they refused. */
export function constraints(db: Db, runId: number) {
	requireRun(db, runId);
	const versions = listPolicies(db, runId);
	const current = versions.at(-1);
	const e = getEnforcement(db, runId);
	const titles = intentTitles(db, runId);
	const blocks = listBlocks(db, runId, { limit: 2000 }).sort((a, b) => (a.last_at < b.last_at ? 1 : a.last_at > b.last_at ? -1 : b.id - a.id));
	const previous = versions.at(-2)?.policy;
	const newKeys = previous ? new Set(previous.rules.map(ruleKey)) : undefined;
	// A rule keeps its count across versions: refusals are matched by what the deciding rule said, not its id.
	const byVersion = new Map(versions.map((v) => [v.version, new Map(v.policy.rules.map((r) => [r.id, ruleKey(r)]))]));
	const refusedBy = (rule: PolicyRule) =>
		blocks.filter((b) => b.rule_id && byVersion.get(b.policy_version ?? current?.version ?? 0)?.get(b.rule_id) === ruleKey(rule)).reduce((n, b) => n + b.count, 0);
	return {
		enforcement: { sandbox: e?.sandbox ?? null, reason: e?.sandbox === "disabled" ? (e.reason ?? null) : null, upstream: e?.upstream ?? null },
		policy: current
			? {
					version: current.version,
					approved_at: current.approved_at,
					inspection: needsInspection(current.policy),
					rules: current.policy.rules.map((r) => ({
						id: r.id,
						effect: r.effect,
						action: r.action,
						host: r.host ?? null,
						cidr: r.cidr ?? null,
						ports: r.ports ?? null,
						methods: r.methods ?? null,
						paths: r.paths ?? null,
						note: r.note ?? null,
						disabled: !!r.disabled,
						added: !!newKeys && !newKeys.has(ruleKey(r)),
						refused: refusedBy(r),
					})),
					advisories: current.policy.advisories.map((text) => ({ text, on: !current.policy.advisories_off.includes(text) })),
				}
			: null,
		// Refusals no rule decided: the default deny (sandbox failures are counted apart).
		default_refused: blocks.filter((b) => !b.rule_id && b.action !== "sandbox").reduce((n, b) => n + b.count, 0),
		versions: versions
			.map((v, i) => ({ version: v.version, approved_at: v.approved_at, reason: v.reason, method: v.approval.method, changes: versionChanges(versions[i - 1]?.policy, v.policy) }))
			.reverse(),
		inspection_notes: INSPECTION_NOTES.slice(1).map((n) => n.replace(/^\s*-\s*/, "")),
		refused: blocks.map((b) => blockBrief(db, b, titles)),
	};
}

/** One refusal: the commands that ran into it, the rules closest to letting it through, and the rule that would. */
export function refusal(db: Db, runId: number, id: number) {
	requireRun(db, runId);
	const b = db.prepare("SELECT * FROM policy_blocks WHERE run_id = ? AND id = ?").get(runId, id) as PolicyBlock | undefined;
	if (!b) throw new ApiError(404, "not_found", `refusal ${id} is not in run ${runId}`);
	const titles = intentTitles(db, runId);
	const pv = b.policy_version ? listPolicies(db, runId).find((v) => v.version === b.policy_version) : getPolicy(db, runId);
	const t = parseTarget(b.action, b.target);
	const rules = (pv?.policy.rules ?? []).filter((r) => !r.disabled);
	const decided = b.rule_id ? rules.find((r) => r.id === b.rule_id) : undefined;
	const closest: Array<{ id: string; effect: string; text: string; why: string }> = [];
	if (decided) closest.push({ id: decided.id, effect: decided.effect, text: describeRule(decided), why: "Denies this on purpose" });
	else if (t.host) {
		for (const r of rules) {
			if (r.effect !== "allow" || r.action === "browser.use" || r.action === "ghidra.use" || !r.host || r.host === "*") continue;
			if (!hostMatches(r.host, canonicalHost(t.host))) continue;
			let why: string | undefined;
			if (!portMatches(r.ports ?? undefined, t.port)) why = "Same host, another port";
			else if (b.action === "http.request" && r.action === "http.request" && t.method && r.methods && !r.methods.includes(t.method)) why = `Same host, not the ${t.method} method`;
			else if (b.action === "http.request" && r.action === "http.request") why = "Same host, another path";
			if (why) closest.push({ id: r.id, effect: r.effect, text: describeRule(r), why });
			if (closest.length === 3) break;
		}
	}
	// A rule that would let it through; none when a deny rule refused it on purpose.
	let suggestion: string | null = null;
	if (!decided && t.host) {
		const ports = t.port ? `  ports ${t.port}` : "";
		suggestion = b.action === "http.request" ? `allow  http.request  host ${t.host}${ports}  methods ${t.method ?? "GET"}` : `allow  net.connect  host ${t.host}${ports}`;
	}
	let commands: Array<{ id: number; summary: string; detail: string | null; state: string | null; at: string }> = [];
	if (hasActivityTable(db)) {
		const shift = (iso: string, s: number) => new Date(Date.parse(iso) + s * 1000).toISOString();
		// Failed commands of the same actor around the time that name the target: the refusal text the
		// sandbox returns names it, and so does a command line that gives it.
		const like = (x: string) => `%${x.replace(/[%_\\]/g, (c) => `\\${c}`)}%`;
		const names: string[] = [b.target];
		if (t.host && t.port) names.push(`${t.host}:${t.port}`);
		if (t.host && (t.port === 80 || t.port === 443 || !t.port)) names.push(`//${t.host}/`, `//${t.host}`);
		if (b.action === "http.request" && t.host && t.path) names.push(`${t.host}${t.port ? `:${t.port}` : ""}${t.path}`);
		const match = names.map(() => "summary LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\'").join(" OR ");
		const method = b.action === "http.request" && t.method && t.method !== "GET" ? ` AND summary LIKE ${JSON.stringify(`%${t.method}%`).replace(/"/g, "'")}` : "";
		commands = db
			.prepare(
				`SELECT id, summary, detail, state, at FROM run_activity
				 WHERE run_id = ? AND kind = 'tool' AND state = 'error' AND actor IN (?, ?) AND COALESCE(intent_id, 0) = ? AND at BETWEEN ? AND ?
				   AND (${match})${method}
				 ORDER BY at LIMIT 8`,
			)
			// A refusal recorded for "planner" without an intent is the front session's command (the planner has no shell).
			.all(runId, b.actor, b.actor === "planner" ? "front" : b.actor, b.intent_id, shift(b.first_at, -90), shift(b.last_at, 90), ...names.flatMap((n) => [like(n), like(n)])) as typeof commands;
	}
	return {
		...blockBrief(db, b, titles),
		parts: t,
		decided_by: decided ? { id: decided.id, effect: decided.effect, text: describeRule(decided), note: decided.note ?? null } : null,
		closest,
		suggestion,
		commands,
	};
}
