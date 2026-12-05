// Footer indicator text (docs/DESIGN.md §9.1).
import type { Db } from "./db.ts";
import { blockCursor, getEnforcement, getPolicy } from "./policy-store.ts";
import { needsInspection } from "../policy/policy.ts";
import { countOpenGoals, getRun, intentCounts, isPaused, listGoals, pauseReason, severityCounts, type RunRow } from "./store.ts";

export type Phase = "planner" | "awaiting_user" | "idle";

interface ThemeLike {
	fg(color: any, text: string): string;
	bold(text: string): string;
}

export function footerText(db: Db, runId: number, opts: { phase: Phase; maxWorkers: number; shortcut: string; theme?: ThemeLike; continueHint?: boolean }): string {
	const run = getRun(db, runId) as RunRow | undefined;
	if (!run) return "";
	const t = opts.theme;
	const color = (c: string, s: string) => (t ? t.fg(c, s) : s);
	const goals = listGoals(db, runId);
	const resolved = goals.length - countOpenGoals(db, runId);
	const counts = intentCounts(db, runId);
	const sev = severityCounts(db, runId);
	const findings = [
		sev.critical ? color("error", `${sev.critical}C`) : "",
		sev.high ? color("error", `${sev.high}H`) : "",
		sev.medium ? color("warning", `${sev.medium}M`) : "",
		sev.low ? `${sev.low}L` : "",
		sev.info ? color("dim", `${sev.info}I`) : "",
	]
		.filter(Boolean)
		.join(" ");
	const hint = color("dim", `${opts.shortcut} panel`);
	const tag = color("accent", `SR#${run.id}`);

	if (run.status === "completed" || run.status === "aborted") {
		return [
			tag,
			color(run.status === "completed" ? "success" : "warning", run.status),
			`goals ${resolved}/${goals.length}`,
			findings ? `F ${findings}` : "no findings",
			run.report_path ? `report: ${run.report_path}` : "",
			// No run is live in this directory: this run is what /security-review continue reopens (docs/DESIGN.md §32).
			opts.continueHint ? color("dim", `/security-review continue ${run.status === "completed" ? "<message>" : "[message]"} continues`) : "",
		]
			.filter(Boolean)
			.join(" · ");
	}

	if (isPaused(run)) {
		// Nothing runs while paused (docs/DESIGN.md §31).
		// A pause the user did not ask for says why (docs/DESIGN.md §35).
		const failed = pauseReason(db, runId)?.failure;
		return [tag, failed ? color("warning", "paused: the model API failed") : "paused", run.auto_mode ? color("accent", "auto") : "", color("dim", "/security-review resume [message] continues"), `goals ${resolved}/${goals.length}`, findings ? `F ${findings}` : "", hint]
			.filter(Boolean)
			.join(" · ");
	}

	let phase: string;
	if (opts.phase === "awaiting_user") phase = color("warning", "awaiting your answer");
	else if (run.status === "needs_attention") phase = color("error", `needs attention · no work in progress, ${goals.length - resolved} goal(s) open`);
	else if (opts.phase === "planner") phase = "planner thinking";
	else if (run.status === "scoping") phase = "scoping";
	else if (counts.running || counts.queued) phase = "waiting for workers";
	else phase = "idle";

	// Auto mode (docs/DESIGN.md §36): requests nobody answers are answered automatically.
	const parts = [tag, run.status === "needs_attention" || phase === run.status ? "" : run.status, phase, run.auto_mode ? color("accent", "auto") : ""];
	const pv = getPolicy(db, runId);
	const refused = blockCursor(db, runId).total;
	const sandboxOff = getEnforcement(db, runId)?.sandbox === "disabled";
	parts.push(
		[
			pv ? `policy v${pv.version}${needsInspection(pv.policy) ? " http" : ""}` : color("warning", "no policy"),
			sandboxOff ? color("error", "⚠ sandbox off") : "",
			refused ? color("warning", `refused ${refused}`) : "",
		]
			.filter(Boolean)
			.join(" "),
	);
	if (run.status !== "scoping") {
		parts.push(`goals ${resolved}/${goals.length}`);
		const attention = (db
			.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'intent' AND state = 'running' AND json_extract(body, '$.attention') IS NOT NULL")
			.get(runId) as { c: number }).c;
		parts.push(`workers ${counts.running}/${opts.maxWorkers}${counts.queued ? ` (+${counts.queued} queued)` : ""}${attention ? ` ⚠${attention}` : ""}`);
		if (findings) parts.push(`F ${findings}`);
	}
	parts.push(hint);
	return parts.filter(Boolean).join(" · ");
}
