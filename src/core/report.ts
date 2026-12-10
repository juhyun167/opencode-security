// Deterministic report.md generator. Reads only the DB (and the artifact directory listing),
// so the same DB always yields the same report. Structure: docs/DESIGN.md §10.
import { existsSync, readdirSync, statSync } from "node:fs";
import { escapeMarkdownText } from "./markdown.ts";
import { join, relative } from "node:path";
import { browserAllowed, ghidraAllowed, needsInspection, ruleLine } from "../policy/policy.ts";
import type { Db } from "./db.ts";
import { baseLanguage } from "./language.ts";
import { categoryLabel, FAMILY_LABELS, TYPE_LABELS } from "../report/types.ts";
import { getEnforcement, listBlocks, listPolicies } from "./policy-store.ts";
import { labelOf, nodeLabel } from "./refs.ts";
import {
	componentCounts,
	getNodeRow,
	getRun,
	getRunLanguage,
	getScope,
	listFindings,
	listGoals,
	listIntents,
	maxEventId,
	type Amendment,
	type NodeRow,
	type RunRow,
	type Severity,
	severityCounts,
	truncate,
	derivedIntents,
	yieldedBy,
	listContinuations,
	workingMs,
} from "./store.ts";

type Row = Record<string, any>;

/** "Finding #3", "Fact #7 (run #1)": a record as the report names it (docs/DESIGN.md §33). */
function recordName(label: string): string {
	return label.charAt(0).toUpperCase() + label.slice(1);
}

export const REPORT_LABELS = {
	en: {
		title: "Security Review Report: Run",
		status: "Status",
		period: "Period",
		targets: "Targets",
		findings: "Findings",
		generated: "Generated",
		execSummary: "1. Executive summary",
		conclusion: "Conclusion",
		noFindings: "No security findings were reported in the reviewed scope.",
		noFindingsAborted: "No findings were recorded before the run was stopped; the reviewed scope is incomplete.",
		topActions: "Top remediation priorities",
		atAGlance: "Findings at a glance",
		goalResults: "Goal results",
		scope: "2. Scope and method",
		inScope: "In scope",
		outOfScope: "Out of scope",
		assumptions: "Assumptions",
		modes: "Assessment modes",
		confirmation: "Scope confirmation record",
		continuations: "Continuations",
		continuedFrom: "Continued from",
		instruction: "Instruction",
		goalsAdded: "Goals added",
		roe: "Rules of engagement",
		roeSandboxOn: "Enforced: every bash command of the planner and workers ran in the sandbox (network connections decided by the policy).",
		roeSandboxOff: "NOT ENFORCED for bash commands: the user chose to run without the sandbox",
		roeInspection: "HTTP inspection: this policy has http.request rules, so the method and path of every HTTP(S) request were checked.",
		roeBrowser: "Browser: workers were allowed a headless Chromium (browser.use). It ran in the sandbox, and its traffic followed the rules above.",
		roeGhidra: "Ghidra: workers were allowed Ghidra (ghidra.use) to analyze binaries, from copies in .opencode-security/ghidra/ imported into the GhidraMCP server's project. The server ran outside the sandbox; workers reached it only through opencode-security's tools, which refused scripts, deleting and other programs of the project. Every call is in the activity record.",
		roeLogins: "Logins by the user (in a browser window that only the user controlled)",
		roeOff: "Items marked [OFF] were switched off by the user and were not applied.",
		autoDecisions: "Decided by auto mode (the user did not answer; a reviewer model answered by what the user wrote)",
		autoApproved: "approved by auto mode",
		roeNoPolicy: "No policy was approved; every network connection from bash was refused.",
		roeVersion: "Policy version",
		roeApproved: "approved",
		roeAdvisories: "Advisories (instructions to the model, not enforced)",
		roeRefused: "Refused accesses",
		roeUpstream: "Upstream proxy",
		findingDetails: "3. Findings",
		coverage: "4. Coverage",
		work: "Work performed",
		reviewedClean: "Reviewed areas without findings",
		openItems: "Open items",
		inventory: "Appendix A. Component inventory",
		artifacts: "Appendix B. Artifacts",
		none: "None.",
		description: "Description",
		impact: "Impact",
		evidence: "Evidence",
		verification: "Verification",
		remediation: "Remediation",
		references: "References",
		trace: "Trace",
		goal: "Goal",
		result: "Result",
		severity: "Severity",
		affected: "Affected components",
		category: "Category",
		intent: "Intent",
		method: "Method",
		doneWhen: "Done when",
		outcome: "Outcome",
		facts: "Facts",
		history: "Changes after the report",
		confirmedBy: "Confirmed by",
		proposedChanges: "Changes proposed and not decided when the run ended: proposed by",
		disputed: "Disputed and not settled when the run ended: contradicted by",
		disputedShort: "disputed",
		refutedRecords: "Refuted and withdrawn records",
		refutedBy: "refuted by",
		withdrawn: "withdrawn by the worker that recorded it",
		goalRevised: "evidence later refuted and removed",
		aborted: "Run was stopped before all goals were resolved.",
	},
	ko: {
		title: "보안 점검 보고서: Run",
		status: "상태",
		period: "기간",
		targets: "대상",
		findings: "발견 사항",
		generated: "생성",
		execSummary: "1. 요약",
		conclusion: "결론",
		noFindings: "점검 범위에서 보고된 보안 약점이 없습니다.",
		noFindingsAborted: "run이 중지되기 전까지 기록된 발견 사항이 없습니다. 점검 범위를 모두 확인하지 못했습니다.",
		topActions: "우선 조치 항목",
		atAGlance: "발견 사항 한눈에 보기",
		goalResults: "Goal 결과",
		scope: "2. 범위와 방법",
		inScope: "범위 안",
		outOfScope: "범위 밖",
		assumptions: "가정",
		modes: "점검 방식",
		confirmation: "범위 승인 기록",
		continuations: "이어 간 기록",
		continuedFrom: "이전 상태",
		instruction: "지시",
		goalsAdded: "추가한 목표",
		roe: "점검 규칙(Rules of engagement)",
		roeSandboxOn: "강제 적용: planner와 worker의 모든 bash 명령이 샌드박스에서 실행되었습니다(네트워크 연결을 정책으로 판정).",
		roeInspection: "HTTP 검사: 이 정책에는 http.request 규칙이 있어, 모든 HTTP(S) 요청의 메서드와 경로를 요청마다 판정했습니다.",
		roeBrowser: "브라우저: worker에게 헤드리스 Chromium 사용을 허용했습니다(browser.use). 브라우저는 샌드박스 안에서 실행되었고, 네트워크 접근은 위 규칙을 따랐습니다.",
		roeGhidra: "Ghidra: worker에게 바이너리 분석용 Ghidra 사용을 허용했습니다(ghidra.use). 분석은 .opencode-security/ghidra/에 만든 사본을 GhidraMCP 서버의 프로젝트로 가져와 진행했습니다. 서버는 샌드박스 밖에서 실행되었으며, worker는 opencode-security의 도구를 통해서만 서버에 접근했습니다. 이 도구는 스크립트 실행, 삭제, 프로젝트의 다른 프로그램에 대한 접근을 거부했습니다. 모든 호출은 활동 기록에 남아 있습니다.",
		roeLogins: "사용자의 직접 로그인(사용자만 조작한 브라우저 창)",
		roeOff: "[OFF] 표시는 사용자가 꺼 둔 항목이며 적용되지 않았습니다.",
		autoDecisions: "auto mode가 내린 결정(사용자가 답하지 않아, 판정 모델이 사용자가 쓴 내용을 기준으로 답함)",
		autoApproved: "auto mode가 승인",
		roeSandboxOff: "bash 명령에는 강제 적용되지 않음: 사용자가 샌드박스 없이 진행하기로 선택",
		roeNoPolicy: "승인된 정책이 없어 bash의 모든 네트워크 연결이 거부되었습니다.",
		roeVersion: "정책 버전",
		roeApproved: "승인",
		roeAdvisories: "권고 사항(모델에 전달한 지시이며 강제되지 않음)",
		roeRefused: "거부된 접근",
		roeUpstream: "상위 프록시",
		findingDetails: "3. 발견 사항 상세",
		coverage: "4. 커버리지",
		work: "수행한 작업",
		reviewedClean: "점검했으나 발견 사항이 없었던 영역",
		openItems: "미해결 항목",
		inventory: "부록 A. 컴포넌트 목록",
		artifacts: "부록 B. Artifact",
		none: "없음.",
		description: "설명",
		impact: "영향",
		evidence: "근거",
		verification: "검증",
		remediation: "조치 방안",
		references: "참고",
		trace: "추적",
		goal: "Goal",
		result: "결과",
		severity: "심각도",
		affected: "영향받는 컴포넌트",
		category: "분류",
		intent: "Intent",
		method: "방식",
		doneWhen: "종료 조건",
		outcome: "결과",
		facts: "Fact",
		history: "보고 이후의 변경",
		confirmedBy: "확인 근거",
		proposedChanges: "run이 끝날 때까지 결정되지 않은 변경 제안:",
		disputed: "이의가 제기되었으나 run이 끝날 때까지 판정되지 않음. 반박한 기록:",
		disputedShort: "이의 제기됨",
		refutedRecords: "반증되거나 철회된 기록",
		refutedBy: "반증 근거:",
		withdrawn: "기록한 worker가 스스로 철회함",
		goalRevised: "이후 반증되어 근거에서 제외됨",
		aborted: "모든 goal이 해결되기 전에 run이 중지되었습니다.",
	},
} as const;

export const SEVERITY_LABELS: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

function cell(text: unknown): string {
	return String(text ?? "")
		.replace(/\|/g, "\\|")
		.replace(/\s*\n\s*/g, " ")
		.trim();
}

function duration(from: string, to: string | null): string {
	const ms = Date.parse(to ?? new Date().toISOString()) - Date.parse(from);
	if (!Number.isFinite(ms) || ms < 0) return "";
	const m = Math.round(ms / 60000);
	return m < 60 ? `${m}m` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

function fmtTime(iso: string | null): string {
	if (!iso) return "";
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return iso;
	const pad = (n: number) => String(n).padStart(2, "0");
	const off = -d.getTimezoneOffset();
	const tz = `UTC${off >= 0 ? "+" : "-"}${pad(Math.floor(Math.abs(off) / 60))}${off % 60 ? `:${pad(Math.abs(off) % 60)}` : ""}`;
	return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())} ${tz}`;
}

const ABBREVIATIONS = /(?:\be\.g|\bi\.e|\betc|\bvs|\bcf|\bapprox|\bincl|\bNo)\.$/i;

/** First sentence of a paragraph, ignoring periods in common abbreviations and inside code. */
export function firstSentence(text: string): string {
	const para = text.trim().split(/\n\s*\n/)[0] ?? "";
	const re = /[.!?。](?=\s|$)/g;
	for (let m = re.exec(para); m; m = re.exec(para)) {
		const head = para.slice(0, m.index + 1);
		if (ABBREVIATIONS.test(head)) continue;
		if ((head.match(/`/g)?.length ?? 0) % 2 === 1) continue;
		return head;
	}
	return para;
}

function block(text: string): string {
	const t = String(text ?? "").trim();
	if (!t) return "";
	return t.includes("\n") && /[`$<>{}]|^\s{4}/m.test(t) ? `\n\n\`\`\`text\n${t.replace(/```/g, "ʼʼʼ")}\n\`\`\`` : ` ${t}`;
}

function listArtifacts(runDir: string): string[] {
	const root = join(runDir, "intents");
	if (!existsSync(root)) return [];
	const out: string[] = [];
	const walk = (dir: string, depth: number) => {
		if (depth > 4 || out.length > 300) return;
		for (const name of readdirSync(dir).sort()) {
			const p = join(dir, name);
			const st = statSync(p);
			if (st.isDirectory()) walk(p, depth + 1);
			else out.push(`${relative(runDir, p)} (${st.size} B)`);
		}
	};
	walk(root, 0);
	return out;
}

/** Fixed texts for a language that is not built in (see src/report/label-pack.ts). */
export interface ReportLabels {
	run: (typeof REPORT_LABELS)["en"];
	severity: Record<Severity, string>;
	types?: Record<string, string>;
	families?: Record<string, string>;
}

export function renderReport(db: Db, runId: number, opts: { runDir: string; language?: string; version?: string; labels?: ReportLabels }): string {
	// The run's own language (docs/DESIGN.md §25); `language` is for runs recorded before languages were stored.
	const language = getRunLanguage(db, runId)?.name ?? opts.language;
	const L: (typeof REPORT_LABELS)["en"] = opts.labels?.run ?? (REPORT_LABELS[baseLanguage(language)] as never);
	const SEV = opts.labels?.severity ?? SEVERITY_LABELS;
	const categoryNames = { types: opts.labels?.types ?? TYPE_LABELS[baseLanguage(language)], families: opts.labels?.families ?? FAMILY_LABELS[baseLanguage(language)] };
	const run = getRun(db, runId) as RunRow;
	const scope = getScope(db, runId);
	const goals = listGoals(db, runId);
	const findings = listFindings(db, { runId });
	const sev = severityCounts(db, runId);
	const intents = listIntents(db, runId);
	const resolved = goals.filter((g) => g.state !== "open").length;
	const out: string[] = [];
	const name = (id: number | null | undefined) => recordName(labelOf(db, id, runId));
	const own = (n: { kind: string; seq: number; run_id: number }) => recordName(nodeLabel(n, runId));

	// Header table
	out.push(`# ${L.title} #${runId}`, "", "| | |", "|---|---|");
	out.push(`| ${L.status} | ${run.status}${goals.length ? ` (${resolved}/${goals.length} goals resolved)` : ""}${run.end_reason ? ` · ${cell(run.end_reason)}` : ""} |`);
	// Time paused or standing ended before a continuation is not counted (docs/DESIGN.md §31, §32).
	const worked = run.paused_ms ? new Date(Date.parse(run.created_at) + workingMs(run)).toISOString() : run.ended_at;
	out.push(`| ${L.period} | ${fmtTime(run.created_at)} → ${fmtTime(run.ended_at)} (${duration(run.created_at, worked)}) |`);
	out.push(`| ${L.targets} | ${scope ? scope.targets.map((t) => `${cell(t.kind)} \`${cell(t.locator)}\``).join(" · ") : "-"} |`);
	out.push(
		`| ${L.findings} | ${(Object.keys(sev) as Severity[]).map((s) => (sev[s] && (s === "critical" || s === "high") ? `**${sev[s]} ${SEV[s]}**` : `${sev[s]} ${SEV[s]}`)).join(" · ")} |`,
	);
	out.push(`| ${L.generated} | ${fmtTime(new Date().toISOString())} · opencode-security ${opts.version ?? ""} · event #${maxEventId(db, runId)} |`, "");
	out.push(`> Request: ${cell(run.request)}`, "");

	const openItems = intents.filter((i) => ["blocked", "exhausted", "failed", "cancelled"].includes(i.state));
	const renderOpenItems = () => {
		out.push(`### ${L.openItems}`, "");
		// Leads count as open only while no intent was derived from their source intent.
		const followUps = intents
			.filter((i) => !derivedIntents(db, i.id).length)
			.flatMap((i) => ((i.body.outcome?.leads ?? []) as Row[]).map((l) => ({ intent: i, f: `${l.title} (${l.evidence})` })));
		const openGoals = goals.filter((g) => g.state === "open");
		if (!openItems.length && !followUps.length && !openGoals.length) out.push(L.none);
		for (const g of openGoals) out.push(`- ${own(g)} still open: ${cell(g.title)}`);
		for (const i of openItems)
			out.push(`- ${own(i)} ${i.state}: ${cell(i.title)} · ${cell(truncate(i.body.outcome?.summary ?? i.body.cancel?.reason ?? i.body.completion?.summary ?? "", 300))}`);
		for (const { intent, f } of followUps) out.push(`- Lead from ${nodeLabel(intent)} not followed up: ${cell(truncate(f, 300))}`);
		out.push("");
	};

	// 1. Executive summary
	out.push(`## ${L.execSummary}`, "");
	if (run.status === "aborted") out.push(`> ${L.aborted}`, "");
	const top = findings[0];
	out.push(
		`**${L.conclusion}:** ${
			top
				? `${findings.length} finding(s); the most severe is ${name(top.id)} [${SEV[top.severity as Severity]}] ${cell(top.title)}${
						top.affected_components.length ? ` affecting \`${cell((top.affected_components as Row[]).map((c) => c.name).join(", "))}\`` : ""
					}.`
				: run.status === "aborted"
					? L.noFindingsAborted
					: L.noFindings
		}`,
		"",
	);
	if (findings.length) {
		out.push(`**${L.topActions}:**`, "");
		findings.slice(0, 3).forEach((f, idx) => {
			const node = getNodeRow(db, f.id)!;
			const first = firstSentence(String(node.body.remediation ?? ""));
			out.push(`${idx + 1}. ${name(f.id)} ${cell(f.title)}: ${cell(truncate(first ?? "", 240))}`);
		});
		out.push("", `### ${L.atAGlance}`, "", `| ID | ${L.severity} | Title | ${L.affected} | ${L.verification} |`, "|---|---|---|---|---|");
		for (const f of findings)
			out.push(
				`| ${name(f.id)} | ${SEV[f.severity as Severity]} | ${cell(f.title)} | ${cell((f.affected_components as Row[]).map((c) => `\`${c.name}\``).join(", ") || "-")} | ${f.verification_status} (${f.verification_method.replace(/_/g, " ")})${f.disputed_by ? ` · ${L.disputedShort}` : ""} |`,
			);
		out.push("");
	}
	if (goals.length) {
		out.push(`### ${L.goalResults}`, "", `| ${L.goal} | ${L.result} | ${L.evidence} |`, "|---|---|---|");
		for (const g of goals) {
			const res = g.body.resolution;
			const ev = ((res?.evidence_ids as number[]) ?? []).map(name);
			const removed = ((res?.revisions as Row[] | undefined) ?? []).map((r) => name(r.removed));
			out.push(`| ${own(g)} ${cell(g.title)} | ${g.state}${res?.reason ? `: ${cell(truncate(res.reason, 160))}` : ""} | ${ev.join(", ") || "-"}${removed.length ? ` (${removed.join(", ")}: ${L.goalRevised})` : ""} |`);
		}
		out.push("");
	}
	if (run.status === "aborted") renderOpenItems();

	// 2. Scope
	out.push(`## ${L.scope}`, "");
	if (scope) {
		out.push(`| Kind | Locator | Notes |`, "|---|---|---|");
		for (const t of scope.targets) out.push(`| ${cell(t.kind)} | \`${cell(t.locator)}\` | ${cell(t.notes ?? "")} |`);
		out.push("", `- **${L.modes}:** ${scope.modes.join(", ")}`);
		if (scope.in_scope.length) out.push(`- **${L.inScope}:** ${scope.in_scope.map(cell).join("; ")}`);
		if (scope.out_of_scope.length) out.push(`- **${L.outOfScope}:** ${scope.out_of_scope.map(cell).join("; ")}`);
		if (scope.assumptions.length) out.push(`- **${L.assumptions}:** ${scope.assumptions.map(cell).join("; ")}`);
		const c = scope.confirmation;
		out.push("", `**${L.confirmation}** (${fmtTime(c.at)}):`, "", "```text", truncate(String(c.answers ?? ""), 4000).replace(/```/g, "ʼʼʼ"), "```", "");
	} else out.push(L.none, "");
	// Reopened with /security-review continue (docs/DESIGN.md §32): when, from what, and what was added.
	const continuations = listContinuations(db, runId);
	if (continuations.length) {
		out.push(`### ${L.continuations}`, "", `| # | ${L.continuedFrom} | ${L.instruction} | ${L.goalsAdded} |`, "|---|---|---|---|");
		continuations.forEach((k, i) =>
			out.push(
				`| ${i + 1} · ${fmtTime(k.at)} | ${k.previous_status}${k.previous_ended_at ? ` (${fmtTime(k.previous_ended_at)})` : ""} | ${cell(truncate(k.message, 600)) || "-"} | ${k.goal_ids.map(name).join(", ") || "-"} |`,
			),
		);
		out.push("");
	}

	// Rules of engagement: approved policy versions, enforcement, refusals
	{
		const policies = listPolicies(db, runId);
		const enforcement = getEnforcement(db, runId);
		const blocks = listBlocks(db, runId);
		out.push(`### ${L.roe}`, "");
		out.push(enforcement?.sandbox === "disabled" ? `> **${L.roeSandboxOff}** (${cell(enforcement.reason ?? "")}).` : `> ${L.roeSandboxOn}`, "");
		if (enforcement?.upstream) out.push(`- **${L.roeUpstream}:** ${cell(enforcement.upstream)}`, "");
		if (!policies.length) out.push(L.roeNoPolicy, "");
		for (const pv of policies) {
			const byAuto = pv.approval.method === "auto" || pv.approval.method === "request:auto";
			out.push(`**${L.roeVersion} ${pv.version}** (${L.roeApproved} ${fmtTime(pv.approved_at)}${byAuto ? `, ${L.autoApproved ?? REPORT_LABELS.en.autoApproved}` : ""}): ${cell(pv.reason)}`, "", "```text");
			for (const r of pv.policy.rules) out.push(ruleLine(r));
			if (!pv.policy.rules.length) out.push("(no rules)");
			out.push("```", "");
		}
		const latest = policies[policies.length - 1];
		if (latest && needsInspection(latest.policy)) out.push(L.roeInspection, "");
		if (policies.some((pv) => browserAllowed(pv.policy))) out.push(L.roeBrowser, "");
		if (policies.some((pv) => ghidraAllowed(pv.policy))) out.push(L.roeGhidra, "");
		const logins = db.prepare("SELECT summary, at FROM run_events WHERE run_id = ? AND kind = 'user_login' ORDER BY id").all(runId) as Array<{ summary: string; at: string }>;
		if (logins.length) {
			out.push(`**${L.roeLogins}:**`, "");
			for (const l of logins) out.push(`- ${fmtTime(l.at)}: ${cell(l.summary)}`);
			out.push("");
		}
		if (latest?.policy.advisories.length) {
			out.push(`**${L.roeAdvisories}:**`, "");
			for (const a of latest.policy.advisories) out.push(`- ${cell(a)}${latest.policy.advisories_off.includes(a) ? " [OFF]" : ""}`);
			out.push("");
		}
		if (policies.some((pv) => pv.policy.rules.some((r) => r.disabled) || pv.policy.advisories_off.length)) out.push(L.roeOff, "");
		// Auto mode (docs/DESIGN.md §36): what was decided in the user's place, for them to read when they are back.
		const decided = db.prepare("SELECT at, summary FROM run_events WHERE run_id = ? AND kind = 'auto_decision' ORDER BY id").all(runId) as Array<{ at: string; summary: string }>;
		if (decided.length) {
			out.push(`**${L.autoDecisions ?? REPORT_LABELS.en.autoDecisions}:**`, "");
			for (const d of decided) out.push(`- ${fmtTime(d.at)}: ${cell(d.summary)}`);
			out.push("");
		}
		if (blocks.length) {
			out.push(`**${L.roeRefused}:** ${blocks.reduce((n, b) => n + b.count, 0)}`, "", "| Actor | Action | Target | Rule | Count | Last |", "|---|---|---|---|---|---|");
			for (const b of blocks.slice(0, 50))
				out.push(
					`| ${b.actor === "planner" ? "planner" : labelOf(db, b.intent_id)} | ${b.action} | \`${cell(b.target)}\` | ${b.rule_id ?? "default"} (v${b.policy_version ?? "-"}) | ${b.count} | ${fmtTime(b.last_at)} |`,
				);
			if (blocks.length > 50) out.push(`| ... | | ${blocks.length - 50} more | | | |`);
			out.push("");
		}
	}

	// 3. Findings
	out.push(`## ${L.findingDetails}`, "");
	if (!findings.length) out.push(L.none, "");
	for (const f of findings) {
		const node = getNodeRow(db, f.id) as NodeRow;
		const b = node.body;
		const goalsProved = (db.prepare("SELECT dst FROM edges WHERE src = ? AND rel = 'proves'").all(f.id) as Row[]).map((r) => name(r.dst));
		const fromIntent = f.from_intent ? name(f.from_intent) : "";
		const upstream = f.from_intent
			? (db.prepare("SELECT e.dst FROM edges e WHERE e.src = ? AND e.rel = 'derived_from'").all(f.from_intent) as Row[]).map((r) => name(r.dst))
			: [];
		out.push(`### ${name(f.id)} [${SEV[f.severity as Severity]}] ${f.title}`, "");
		out.push(`| ${L.category} | CWE | ${L.verification} | ${L.affected} |`, "|---|---|---|---|");
		out.push(
			`| ${cell(categoryLabel(String(f.category), categoryNames))} | ${cell(f.cwe ?? "-")} | ${f.verification_status} · ${f.verification_method.replace(/_/g, " ")} | ${cell((f.affected_components as Row[]).map((c) => `\`${c.kind}: ${c.name}\``).join(", ") || "-")} |`,
			"",
		);
		out.push(`**${L.description}**${block(b.description)}`, "");
		out.push(`**${L.impact}**${block(b.impact)}`, "");
		out.push(`**${L.evidence}**${block(b.evidence)}${(b.artifact_paths as string[] | undefined)?.length ? ` (artifact: ${(b.artifact_paths as string[]).map((p) => `\`${p}\``).join(", ")})` : ""}`, "");
		out.push(`**${L.verification}**${block(b.verification?.summary ?? "")}`, "");
		const ref = (id: number) => {
			const n = getNodeRow(db, id);
			return n ? `${name(id)} (${cell(truncate(n.title, 120))})` : name(id);
		};
		const confirming = (db.prepare("SELECT src FROM edges WHERE dst = ? AND rel = 'confirms' ORDER BY src").all(f.id) as Row[])
			.map((r) => getNodeRow(db, r.src))
			.filter((n): n is NodeRow => !!n && n.run_id === runId && n.state === "recorded");
		if (confirming.length) {
			out.push(`**${L.confirmedBy}**`, "");
			for (const c of confirming) out.push(`- ${own(c)} (${c.body.confidence}) ${cell(c.title)}: ${cell(truncate(String(c.body.evidence ?? ""), 400))}`);
			out.push("");
		}
		// Changes of the finding's text, title, category, CWE, and components are shown as the values now, without what they replaced.
		const amendments = ((b.amendments ?? []) as Amendment[]).filter((a) => a.field === "severity" || a.field === "verification");
		if (amendments.length) {
			out.push(`**${L.history}**`, "");
			for (const a of amendments)
				out.push(
					`- ${fmtTime(a.at)} · ${a.field} ${a.from} → ${a.to} · ${/^worker:\d+$/.test(a.by) ? name(Number(a.by.slice(7))) : a.by}${a.evidence_ids.length ? ` · ${a.evidence_ids.map(ref).join(", ")}` : ""}: ${cell(truncate(a.reason, 240))}`,
				);
			out.push("");
		}
		if (f.disputed_by) out.push(`> ${L.disputed} ${(f.disputed_by as number[]).map(ref).join(", ")}`, "");
		const proposals = ((b.revisions ?? []) as Array<{ fact_id: number; status: string }>).filter((r) => r.status === "open");
		if (proposals.length) out.push(`> ${L.proposedChanges ?? REPORT_LABELS.en.proposedChanges} ${proposals.map((r) => ref(r.fact_id)).join(", ")}`, "");
		out.push(`**${L.remediation}**${block(b.remediation)}`, "");
		if ((b.references as string[] | undefined)?.length) out.push(`**${L.references}** ${(b.references as string[]).map(cell).join(", ")}`, "");
		out.push(`**${L.trace}** ${[goalsProved.join(", "), fromIntent, upstream.length ? `upstream ${upstream.join(", ")}` : ""].filter(Boolean).join(" ← ") || "-"}`, "");
	}

	// 4. Coverage
	out.push(`## ${L.coverage}`, "", `### ${L.work}`, "");
	if (!intents.length) out.push(L.none, "");
	else {
		out.push(`| ${L.intent} | ${L.method} | ${L.doneWhen} | ${L.outcome} | ${L.facts} | ${L.findings} |`, "|---|---|---|---|---|---|");
		for (const i of intents) {
			const y = yieldedBy(db, i.id);
			out.push(
				`| ${own(i)} ${cell(i.title)} | ${cell(i.body.method)} | ${cell(truncate(String(i.body.done_when ?? "-"), 160))} | ${i.state} | ${y.filter((r) => r.kind === "fact").length} | ${y.filter((r) => r.kind === "finding").length} |`,
			);
		}
		out.push("");
	}
	const refuted = (db.prepare("SELECT id FROM nodes WHERE run_id = ? AND kind IN ('fact','finding') AND state = 'dismissed' AND json_extract(body, '$.triage.cause') IN ('refuted','retracted') ORDER BY id").all(runId) as Row[]).map(
		(r) => getNodeRow(db, r.id) as NodeRow,
	);
	if (refuted.length) {
		out.push(`### ${L.refutedRecords}`, "");
		for (const n of refuted) {
			const t = n.body.triage;
			const by = ((t.refuted_by ?? []) as number[]).map((id) => {
				const e = getNodeRow(db, id);
				return `${name(id)}${e ? ` (${cell(truncate(e.title, 120))})` : ""}`;
			});
			out.push(`- ${own(n)} ${cell(n.title)} · ${t.cause === "retracted" ? `${L.withdrawn} · ` : ""}${L.refutedBy} ${by.join(", ") || "-"}${t.cause === "refuted" ? ` · ${cell(truncate(String(t.reason ?? ""), 240))}` : ""}`);
		}
		out.push("");
	}
	const triaged = db
		.prepare("SELECT id, state, title, json_extract(body, '$.triage.duplicate_of') dup, json_extract(body, '$.triage.reason') reason FROM nodes WHERE run_id = ? AND kind = 'finding' AND state <> 'reported' AND COALESCE(json_extract(body, '$.triage.cause'), '') NOT IN ('refuted','retracted') ORDER BY id")
		.all(runId) as Row[];
	if (triaged.length) {
		out.push(`### Triaged findings`, "");
		for (const f of triaged) out.push(`- ${name(f.id)} ${f.state}${f.dup ? ` of ${name(f.dup)}` : ""}: ${cell(f.title)}${f.reason ? ` (${cell(truncate(f.reason, 200))})` : ""}`);
		out.push("");
	}
	out.push(`### ${L.reviewedClean}`, "");
	const clean = intents.filter((i) => i.state === "done" && !yieldedBy(db, i.id).some((r) => r.kind === "finding"));
	if (!clean.length) out.push(L.none, "");
	for (const i of clean) {
		out.push(`- **${own(i)} ${cell(i.title)}**: ${cell(truncate(i.body.outcome?.summary ?? i.body.completion?.summary ?? "", 300))}`);
		for (const f of yieldedBy(db, i.id).filter((r) => r.kind === "fact" && r.state === "recorded")) out.push(`  - ${name(f.id)}: ${cell(f.title)}`);
	}
	out.push("");
	if (run.status !== "aborted") renderOpenItems();

	// Appendices
	out.push(`## ${L.inventory}`, "");
	const counts = componentCounts(db, runId);
	const kinds = db
		.prepare("SELECT kind, COUNT(*) c FROM components WHERE id IN (SELECT component_id FROM run_components WHERE run_id = ?) GROUP BY kind ORDER BY kind")
		.all(runId) as Row[];
	out.push(`web ${counts.web} · code ${counts.code} · mobile ${counts.mobile} · binary ${counts.binary}`, "");
	if (kinds.length) {
		out.push("| Kind | Count |", "|---|---|");
		for (const k of kinds) out.push(`| ${k.kind} | ${k.c} |`);
		out.push("");
	}
	const withFindings = db
		.prepare(
			`SELECT DISTINCT c.id, c.kind, c.name FROM node_components nc JOIN nodes n ON n.id = nc.node_id JOIN components c ON c.id = nc.component_id
       WHERE n.run_id = ? AND n.kind = 'finding' AND n.state = 'reported' AND nc.role = 'affected' ORDER BY c.kind, c.name`,
		)
		.all(runId) as Row[];
	if (withFindings.length) {
		out.push("Components with findings:", "");
		for (const c of withFindings) {
			const chain: string[] = [];
			let cur: Row | undefined = db.prepare("SELECT id, kind, name, parent_id FROM components WHERE id = ?").get(c.id) as Row;
			for (let d = 0; cur && d < 5; d++) {
				chain.unshift(`${cur.kind}: ${cur.name}`);
				cur = cur.parent_id ? (db.prepare("SELECT id, kind, name, parent_id FROM components WHERE id = ?").get(cur.parent_id) as Row) : undefined;
			}
			out.push(`- \`${cell(chain.join(" › "))}\``);
		}
		out.push("");
	}
	out.push(`## ${L.artifacts}`, "");
	const files = listArtifacts(opts.runDir);
	if (!files.length) out.push(L.none);
	for (const f of files) out.push(`- \`${f}\``);
	out.push("");
	// Recorded text may hold "$" and "<" (shell variables, markup); escape them outside code for every viewer.
	return escapeMarkdownText(out.join("\n"));
}
