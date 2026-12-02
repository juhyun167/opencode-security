// Gather what the consolidated report covers: completed runs and their reported findings, with the
// records each finding rests on. Read-only. See docs/DESIGN.md §17.3.
import type { Db } from "../core/db.ts";
import { baseLanguage, detectLanguageName } from "../core/language.ts";
import { getNodeRow, getRunLanguage, getScope, listFacts, listFindings, type RunRow } from "../core/store.ts";
import type { LabelPack } from "./label-pack.ts";
import { resolveType, type TypeResolution } from "./types.ts";

export type ReportLanguage = "ko" | "en";

export interface ReportFact {
	id: number;
	title: string;
	detail: string;
	evidence: string;
}

export interface ReportFinding {
	/** Internal id: the key the consolidation works with; never shown. */
	id: number;
	/** The number shown: finding #<number> of its run (docs/DESIGN.md §33). */
	number: number;
	runId: number;
	title: string;
	severity: "critical" | "high" | "medium" | "low" | "info";
	category: string;
	cwe: string | null;
	type: TypeResolution;
	verification: { status: "confirmed" | "likely"; method: string; summary: string };
	description: string;
	impact: string;
	evidence: string;
	remediation: string;
	references: string[];
	locations: string[];
	createdAt: string;
	/** Facts recorded by the same intent: the observations behind the finding. */
	facts: ReportFact[];
	/** Facts of other completed runs that name this finding in contradicts or confirms (docs/DESIGN.md §27.7). */
	otherRunFacts: Array<{ id: number; number: number; runId: number; rel: "contradicts" | "confirms"; title: string }>;
}

export interface ReportRun {
	id: number;
	request: string;
	endedAt: string | null;
	modes: string[];
	targets: string[];
	outOfScope: string[];
}

export interface DismissedFinding {
	id: number;
	number: number;
	runId: number;
	title: string;
	reason: string;
}

export interface ReportInput {
	/** Which built-in sentence rules and fixed texts apply: Korean, or English for every other language. */
	language: ReportLanguage;
	/** English name of the language the report is written in (docs/DESIGN.md §25); absent: the built-in one. */
	languageName?: string;
	/** Fixed texts translated into languageName, when it is not built in (set by the caller: see ensureLabels). */
	labels?: LabelPack;
	runs: ReportRun[];
	/** Ended runs left out because they did not complete. */
	abortedRuns: number[];
	findings: ReportFinding[];
	dismissed: DismissedFinding[];
	/** Findings the planner marked as duplicates within their run (not shown). */
	duplicateCount: number;
}

export const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** The language of a run: the stored one, or for older runs the one its request is written in. */
function languageOf(db: Db, run: { id: number; request: string }): string {
	return getRunLanguage(db, run.id)?.name ?? detectLanguageName(run.request);
}

/** Korean when the text contains Hangul, English otherwise. */
export function detectLanguage(text: string): ReportLanguage {
	return /[\uac00-\ud7a3]/.test(text) ? "ko" : "en";
}

const str = (v: unknown) => (typeof v === "string" ? v : v === undefined || v === null ? "" : String(v));

export function collectReport(db: Db): ReportInput | undefined {
	const runRows = db.prepare("SELECT * FROM runs WHERE status IN ('completed','aborted') ORDER BY id").all() as unknown as RunRow[];
	const completed = runRows.filter((r) => r.status === "completed");
	if (!completed.length) return undefined;
	const latest = [...completed].sort((a, b) => String(b.ended_at ?? b.created_at).localeCompare(String(a.ended_at ?? a.created_at)) || b.id - a.id)[0]!;
	const findings: ReportFinding[] = [];
	const dismissed: DismissedFinding[] = [];
	let duplicateCount = 0;
	const factCache = new Map<number, ReportFact[]>();
	const factsOf = (runId: number, intentId: number | null): ReportFact[] => {
		if (!intentId) return [];
		if (!factCache.has(intentId))
			factCache.set(
				intentId,
				listFacts(db, { runId, intentId, limit: 12 }).facts.map((f) => {
					const n = getNodeRow(db, f.id as number);
					return { id: f.id as number, title: str(f.title), detail: str(n?.body.detail).slice(0, 1500), evidence: str(n?.body.evidence).slice(0, 1500) };
				}),
			);
		return factCache.get(intentId)!;
	};
	for (const run of completed) {
		for (const f of listFindings(db, { runId: run.id })) {
			const node = getNodeRow(db, f.id as number);
			if (!node) continue;
			const b = node.body;
			findings.push({
				id: f.id as number,
				number: node.seq,
				runId: run.id,
				title: str(f.title),
				severity: f.severity,
				category: str(f.category),
				cwe: f.cwe ?? null,
				type: resolveType(f.category, f.cwe),
				verification: { status: f.verification_status, method: f.verification_method, summary: str(b.verification?.summary) },
				description: str(b.description),
				impact: str(b.impact),
				evidence: str(b.evidence),
				remediation: str(b.remediation),
				references: Array.isArray(b.references) ? b.references.map(str) : [],
				locations: (f.affected_components as Array<{ name: string }>).map((c) => c.name),
				createdAt: node.created_at,
				facts: factsOf(run.id, (f.from_intent as number | null) ?? null),
				otherRunFacts: (db
					.prepare("SELECT n.id, n.seq, n.run_id, e.rel, n.title FROM edges e JOIN nodes n ON n.id = e.src WHERE e.dst = ? AND e.rel IN ('contradicts','confirms') AND n.run_id <> ? AND n.state = 'recorded' ORDER BY n.id")
					.all(f.id as number, run.id) as Array<{ id: number; seq: number; run_id: number; rel: "contradicts" | "confirms"; title: string }>)
					.filter((o) => completed.some((r) => r.id === o.run_id))
					.map((o) => ({ id: o.id, number: o.seq, runId: o.run_id, rel: o.rel, title: str(o.title) })),
			});
		}
		for (const f of listFindings(db, { runId: run.id, state: "dismissed" })) {
			const node = getNodeRow(db, f.id as number);
			dismissed.push({ id: f.id as number, number: node?.seq ?? 0, runId: run.id, title: str(f.title), reason: str(node?.body.triage?.reason) });
		}
		duplicateCount += listFindings(db, { runId: run.id, state: "duplicate" }).length;
	}
	return {
		language: baseLanguage(languageOf(db, latest)),
		languageName: languageOf(db, latest),
		runs: completed.map((r) => {
			const scope = getScope(db, r.id);
			return {
				id: r.id,
				request: r.request,
				endedAt: r.ended_at,
				modes: scope?.modes ?? [],
				targets: (scope?.targets ?? []).map((t) => `${t.kind} ${t.locator}`),
				outOfScope: scope?.out_of_scope ?? [],
			};
		}),
		abortedRuns: runRows.filter((r) => r.status === "aborted").map((r) => r.id),
		findings,
		dismissed,
		duplicateCount,
	};
}
