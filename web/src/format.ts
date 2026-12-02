// Words and numbers as the page shows them.
import { categoryLabel, FAMILY_LABELS, TYPE_LABELS } from "../../src/report/types.ts";
import type { Severity } from "./types.ts";

export const SEVERITY_NAME: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

export const METHOD_NAME: Record<string, string> = {
	behavioral_observation: "behavioral observation",
	source_review: "source review",
	configuration_review: "configuration review",
};

const CATEGORY_NAMES = { types: TYPE_LABELS.en, families: FAMILY_LABELS.en };

/** Finding types (idor) and the families of earlier records (access-control) by name; other ids as words. */
export function categoryName(category: string): string {
	const named = categoryLabel(category, CATEGORY_NAMES);
	if (named !== category) return named;
	const s = category.replace(/[-_]+/g, " ");
	return s.charAt(0).toUpperCase() + s.slice(1);
}

export function plural(n: number, one: string, many = `${one}s`): string {
	return `${n} ${n === 1 ? one : many}`;
}

/** "42m 18s", "1h 02m". */
export function duration(fromIso: string, toIso?: string | null, now = Date.now()): string {
	return span((toIso ? Date.parse(toIso) : now) - Date.parse(fromIso));
}

/** A run's working time: from its start to its end (or the pause, or now), less the time it was paused (DESIGN.md §5.5). */
export function runTime(run: { created_at: string; ended_at: string | null; paused_at?: string | null; paused_ms?: number }, now = Date.now()): string {
	const end = run.ended_at ? Date.parse(run.ended_at) : run.paused_at ? Date.parse(run.paused_at) : now;
	return span(end - Date.parse(run.created_at) - (run.paused_ms ?? 0));
}

function span(ms: number): string {
	if (!Number.isFinite(ms) || ms < 0) return "";
	const s = Math.floor(ms / 1000);
	if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
	return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
}

export function localTime(iso: string | null | undefined): string {
	if (!iso) return "";
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return iso;
	const p = (n: number) => String(n).padStart(2, "0");
	return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function clock(d: Date): string {
	return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

export const RUN_STATUS: Record<string, string> = { scoping: "scoping", active: "active", paused: "paused", needs_attention: "needs attention", completed: "completed", aborted: "aborted" };

export const hasHangul = (s: string) => /[\u1100-\u11ff\u3130-\u318f\uac00-\ud7a3]/.test(s);
