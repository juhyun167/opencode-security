// What the planner and workers read about records (docs/DESIGN.md §33). Store functions work with
// internal ids; these turn their results into the numbers shown: a record of one kind by its number
// (finding_id: 3), a reference that may name several kinds by its label ("fact #7"), and a record of
// another run with "(run #N)".
import type { Db } from "./db.ts";
import { authorLabel, labelOf, labelsOf, nodeKey, nodeLabel, seqOf, seqsOf } from "./refs.ts";
import { getComponentDetail, getNodeRow, listPlan, type NodeRow, type PlanStep, searchHistory, workerReport, yieldedBy, derivedIntents } from "./store.ts";

type Row = Record<string, any>;

/** The fields of a record body that hold internal ids, with the numbers shown instead. */
export function presentBody(db: Db, node: NodeRow): Row {
	const b = { ...node.body } as Row;
	const view = node.run_id;
	const labels = (ids: unknown) => (Array.isArray(ids) ? labelsOf(db, ids as number[], view) : ids);
	const resolution = (r: Row | undefined): Row | undefined =>
		r
			? {
					...r,
					...(r.evidence_ids ? { evidence_ids: labels(r.evidence_ids) } : {}),
					...(Array.isArray(r.revisions) ? { revisions: (r.revisions as Row[]).map((v) => ({ ...v, removed: labelOf(db, v.removed, view) })) } : {}),
				}
			: r;
	if (b.resolution) b.resolution = resolution(b.resolution);
	if (Array.isArray(b.reopened)) b.reopened = (b.reopened as Row[]).map((r) => ({ ...r, because: labelOf(db, r.because, view), previous: resolution(r.previous) }));
	if (Array.isArray(b.disputes)) b.disputes = (b.disputes as Row[]).map(({ fact_id, ...d }) => ({ fact: labelOf(db, fact_id, view), ...d }));
	if (Array.isArray(b.revisions)) b.revisions = (b.revisions as Row[]).map(({ fact_id, ...r }) => ({ fact: labelOf(db, fact_id, view), ...r }));
	if (b.triage)
		b.triage = {
			...b.triage,
			...(b.triage.duplicate_of ? { duplicate_of: labelOf(db, b.triage.duplicate_of, view) } : {}),
			...(Array.isArray(b.triage.refuted_by) ? { refuted_by: labels(b.triage.refuted_by) } : {}),
		};
	if (Array.isArray(b.amendments)) b.amendments = (b.amendments as Row[]).map((a) => ({ ...a, evidence_ids: labels(a.evidence_ids), by: authorLabel(db, String(a.by)) }));
	return b;
}

/** security_get_node: one record in full, with the records it is linked to. */
export function nodeDetail(db: Db, id: number): Row {
	const node = getNodeRow(db, id)!;
	const view = node.run_id;
	const edges = (rows: Row[]) => rows.map((e) => ({ rel: e.rel, record: labelOf(db, e.id, view), state: e.state, title: e.title }));
	const out = db.prepare("SELECT e.rel, n.id, n.state, n.title FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? ORDER BY n.kind, n.seq").all(id) as Row[];
	const inc = db.prepare("SELECT e.rel, n.id, n.state, n.title FROM edges e JOIN nodes n ON n.id = e.src WHERE e.dst = ? ORDER BY n.kind, n.seq").all(id) as Row[];
	const components = db
		.prepare("SELECT c.id, c.kind, c.name, nc.role FROM node_components nc JOIN components c ON c.id = nc.component_id WHERE nc.node_id = ?")
		.all(id);
	const attrs = node.kind === "finding" ? db.prepare("SELECT severity, category, cwe, verification_status, verification_method FROM finding_attrs WHERE node_id = ?").get(id) : undefined;
	return {
		record: nodeLabel(node),
		id: node.seq,
		run_id: node.run_id,
		kind: node.kind,
		state: node.state,
		title: node.title,
		body: presentBody(db, node),
		author: authorLabel(db, node.author),
		created_at: node.created_at,
		updated_at: node.updated_at,
		...(attrs ? { attrs } : {}),
		edges_out: edges(out),
		edges_in: edges(inc),
		components,
	};
}

/** A row of listFacts. */
export function presentFact(db: Db, f: Row): Row {
	const { id, from_intent, disputed_by, ...rest } = f;
	return { id: seqOf(db, id), ...rest, from_intent: seqOf(db, from_intent) ?? null, ...(disputed_by ? { disputed_by: seqsOf(db, disputed_by) } : {}) };
}

/** A row of listFindings. */
export function presentFinding(db: Db, f: Row): Row {
	const { id, from_intent, disputed_by, ...rest } = f;
	return { id: seqOf(db, id), ...rest, from_intent: seqOf(db, from_intent) ?? null, ...(disputed_by ? { disputed_by: seqsOf(db, disputed_by) } : {}) };
}

export function presentPlan(db: Db, steps: PlanStep[]): Row[] {
	return steps.map((s) => ({ ...s, intent_ids: seqsOf(db, s.intent_ids) }));
}

export function planOf(db: Db, runId: number): Row[] {
	return presentPlan(db, listPlan(db, runId));
}

/** Records an intent yielded, by label. */
export function yieldedLabels(db: Db, intentId: number): Row[] {
	return yieldedBy(db, intentId).map((y) => ({ record: labelOf(db, y.id), state: y.state, title: y.title, ...(y.severity ? { severity: y.severity } : {}) }));
}

/** security_get_worker_report. */
export function presentWorkerReport(db: Db, runId: number, intentId: number): Row {
	const r = workerReport(db, runId, intentId);
	return { ...r, intent_id: seqOf(db, intentId), followed_up_by_intents: seqsOf(db, derivedIntents(db, intentId)), recorded: yieldedLabels(db, intentId) };
}

/** security_search_history: each result with the label to pass in parent_ids. */
export function presentSearch(db: Db, rows: Row[], viewRunId?: number): Row[] {
	return rows.map((r) => {
		const k = nodeKey(db, r.id)!;
		return { record: nodeLabel(k, viewRunId ?? -1), run_id: r.run_id, kind: r.kind, state: r.state, title: r.title };
	});
}

export function searchResults(db: Db, opts: Parameters<typeof searchHistory>[1], viewRunId?: number): Row[] {
	return presentSearch(db, searchHistory(db, opts), viewRunId);
}

/** security_get_component: the records about it, labeled from the run in view. */
export function presentComponent(db: Db, id: number, depth: number, viewRunId?: number): Row {
	const c = getComponentDetail(db, id, depth);
	return { ...c, records: (c.records as Row[]).map((r) => ({ record: labelOf(db, r.id, viewRunId), kind: r.kind, state: r.state, title: r.title, role: r.role })) };
}
