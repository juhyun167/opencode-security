// Consolidated report: group duplicate findings, have the model write each entry and the summary,
// validate every reply, and fall back to the recorded text where a reply cannot be used.
// Facts (severity, verification, type, locations, sources, numbers) come from the records, never
// from the model. See docs/DESIGN.md §17.
import type { ReportFinding, ReportInput, ReportLanguage } from "./collect.ts";
import { SEVERITY_RANK } from "./collect.ts";
import { fillTask, GROUPING_TASK, reportSystemPrompt, retryMessage, SUMMARY_TASK, WRITING_TASK } from "./prompts.ts";
import { fallbackType, type FindingType, TYPE_DEFINITIONS } from "./types.ts";
import { baseLanguage, languageIssues, languageName, notInLanguage } from "../core/language.ts";

/** One model call: system prompt and a single user message in, text out. */
export type Complete = (system: string, user: string) => Promise<string>;

export interface Group {
	findingIds: number[];
	reason?: string;
	contradictedBy: number[];
	type: FindingType;
	/** How the type was decided. */
	typeSource: "records" | "model" | "fallback";
}

export interface Step {
	text: string;
	code?: string;
	lang?: string;
}

export interface Entry {
	number: number;
	group: Group;
	findings: ReportFinding[];
	severity: ReportFinding["severity"];
	verified: boolean;
	methods: string[];
	cwes: string[];
	locations: string[];
	title: string;
	problem: string[];
	impact: string[];
	evidence: string[];
	remediation: string[];
	stepsKind: "reproduction" | "identification" | "none";
	steps: Step[];
	/** The model's text could not be used; the recorded text is shown instead. */
	fallback: boolean;
	/** Why the model's text could not be used (the first structure problem or the call error). */
	fallbackReason?: string;
	/** Steps whose code block was dropped because it was not found in the records. */
	droppedCode: number;
	/** Style problems left in the model's text after the retry; the text is shown as written. */
	styleIssues: string[];
}

/** One model call, kept for the debug file (.opencode-security/report-debug.json). */
export interface TranscriptItem {
	stage: string;
	attempt: number;
	promptChars: number;
	reply: string;
	error?: string;
	problems: string[];
}

export interface Consolidated {
	language: ReportLanguage;
	entries: Entry[];
	summary: string[];
	priorities: string[];
	summaryFallback: boolean;
	groupingFallback: boolean;
	/** Problems met while writing the report, one line each, for the appendix and the notification. */
	notes: string[];
	modelCalls: number;
	transcript: TranscriptItem[];
}

export interface ConsolidateOptions {
	onProgress?: (message: string) => void;
	batchSize?: number;
}

// ── JSON and text checks ────────────────────────────────────────

/**
 * How serious a problem with the model's text is (docs/DESIGN.md §17.4). After the retry, an entry
 * with a structure problem falls back to the recorded text; a code block that is not in the records is
 * dropped from its step; a style problem is accepted and listed in the appendix.
 */
export type IssueLevel = "structure" | "code" | "style";
export interface Issue {
	level: IssueLevel;
	message: string;
}

const issue = (level: IssueLevel, message: string): Issue => ({ level, message });
const messages = (issues: Issue[]) => issues.map((i) => i.message);

/** The reply ended because it reached the output limit (stopReason "length"). */
export class TruncatedReplyError extends Error {
	constructor(message = "the reply was cut off at the model's output limit") {
		super(message);
		this.name = "TruncatedReplyError";
	}
}

/** The reply holds no usable JSON object. */
export class UnparsableReplyError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "UnparsableReplyError";
	}
}

/** The JSON object in a reply (tolerates a code fence or text around it). */
export function parseReply(text: string): Record<string, unknown> {
	const start = text.indexOf("{");
	const end = text.lastIndexOf("}");
	if (start < 0 || end <= start) throw new UnparsableReplyError("the reply contains no JSON object");
	let value: unknown;
	try {
		value = JSON.parse(text.slice(start, end + 1));
	} catch (error) {
		throw new UnparsableReplyError(`the reply is not valid JSON (${(error as Error).message})`);
	}
	if (!value || typeof value !== "object" || Array.isArray(value)) throw new UnparsableReplyError("the reply is not a JSON object");
	return value as Record<string, unknown>;
}

const strings = (v: unknown): string[] | undefined => (Array.isArray(v) && v.every((x) => typeof x === "string") ? (v as string[]).map((x) => x.trim()) : undefined);

/** Text outside inline code. */
function prose(text: string): string {
	return text.replace(/`[^`]*`/g, "CODE").trim();
}

/**
 * Sentences of a bullet. Korean sentences end after a Hangul syllable or closing bracket or quote
 * followed by "." "!" "?", so version numbers, file names, and abbreviations do not split a sentence.
 */
function splitSentences(text: string, language: string): string[] {
	const boundary = baseLanguage(language) === "ko" ? /(?<=[\uac00-\ud7a3)\]"'\u201d\u2019][.!?])\s+(?=\S)/ : /(?<=(?<!\b(?:e\.g|i\.e|etc|vs|cf|No|[A-Z]|\d))[.!?])\s+(?=\S)/;
	return text
		.split(boundary)
		.map((s) => s.trim())
		.filter(Boolean);
}

/**
 * Problems with one bullet or step text: it must be complete sentences in the report's language and
 * register. Korean sentences end in the formal polite style (-니다); English ones with a period.
 * An empty text or the wrong language is a structure problem; everything else is style.
 */
export function sentenceIssues(text: string, language: string, where: string): Issue[] {
	const out: Issue[] = [];
	if (!text) return [issue("structure", `${where} is empty`)];
	if (text.includes("\u2014")) out.push(issue("style", `${where} uses an em dash; use a colon, a conjunction, or two sentences`));
	if (/\n/.test(text)) out.push(issue("style", `${where} spans several lines; write one or two sentences`));
	for (const m of languageIssues(text, language, where)) out.push(issue("style", m));
	const p = prose(text);
	const sentences = splitSentences(p, language);
	if (sentences.length > 2) out.push(issue("style", `${where} has ${sentences.length} sentences; keep a bullet to one or two sentences and move the rest to another bullet or leave it out`));
	if (baseLanguage(language) === "ko") {
		if (!/[\uac00-\ud7a3]/.test(p)) out.push(issue("structure", `${where} is not written in Korean`));
		else
			for (const s of sentences) {
				// A trailing parenthetical, or a colon followed by code ("응답했습니다: `200 OK`."), follows the ending.
				const core = s.replace(/\s*\([^()]*\)(?=[.!?]?$)/, "").replace(/\s*[:\uff1a]\s*CODE(?:\s*,\s*CODE)*\s*([.!?]?)$/, ".");
				if (!/(니다|니까)[.!?]$/.test(core)) {
					const end = core.slice(-12);
					if (/(함|음|됨|임|필요|가능|없음|있음)\.?$/.test(core)) out.push(issue("style", `${where} ends in note style ("…${end}"); end with -습니다/-입니다/-합니다`));
					else if (/요[.!?]?$/.test(core)) out.push(issue("style", `${where} ends with -요 ("…${end}"); use -습니다/-입니다/-합니다`));
					else if (/다[.!?]?$/.test(core)) out.push(issue("style", `${where} uses the plain -다 ending ("…${end}"); use -습니다/-입니다/-합니다`));
					else out.push(issue("style", `${where} is not a complete sentence ending in -니다. ("…${end}")`));
				}
			}
	} else {
		// English and every language without built-in sentence rules: the right language, and a full stop of any script.
		const name = languageName(language) ?? "English";
		const wrong = name === "English" ? (/[\uac00-\ud7a3]/.test(p.replace(/CODE/g, "")) ? "x" : undefined) : notInLanguage(p.replace(/CODE/g, ""), name);
		if (wrong) out.push(issue("structure", `${where} is not written in ${name}`));
		else if (!/[.!?\u3002\uff01\uff1f\u0964]["')\]\u300d\u300f]*$/.test(p) && !/[:\uff1a]\s*CODE$/.test(p)) out.push(issue("style", `${where} must be complete sentences ending with a period`));
	}
	return out;
}

/** sentenceIssues as plain messages. */
export function sentenceProblems(text: string, language: string, where: string): string[] {
	return messages(sentenceIssues(text, language, where));
}

function titleIssues(title: string, language: string, where: string): Issue[] {
	const name = languageName(language) ?? "English";
	const out: Issue[] = [];
	if (!title) return [issue("structure", `${where} is empty`)];
	if ([...title].length > 90) out.push(issue("style", `${where} is longer than 90 characters`));
	if (/\n/.test(title)) out.push(issue("structure", `${where} must be one line`));
	if (title.includes("\u2014")) out.push(issue("style", `${where} uses an em dash`));
	if (/[.\u3002]$/.test(title)) out.push(issue("style", `${where} must not end with a period`));
	for (const m of languageIssues(title, language, where)) out.push(issue("style", m));
	if (name === "Korean") {
		if (!/[\uac00-\ud7a3]/.test(prose(title))) out.push(issue("structure", `${where} is not written in Korean`));
		else if (!/니다$/.test(prose(title).replace(/[.]$/, "").replace(/\s*\([^()]*\)$/, ""))) out.push(issue("style", `${where} must be a short sentence ending in -니다 (without a period)`));
	}
	else if (name === "English" ? /[\uac00-\ud7a3]/.test(prose(title).replace(/CODE/g, "")) : !!notInLanguage(prose(title).replace(/CODE/g, ""), name)) out.push(issue("structure", `${where} is not written in ${name}`));
	return out;
}

/** Text with all whitespace removed, so spacing differences in either direction do not matter. */
const squash = (s: string) => s.replace(/\s+/g, "");
/**
 * Lines of a code block that do not occur in the records. Only whitespace differences are ignored, in
 * either direction (`{"id": 1}` in the records matches `{"id":1}`): code is copied verbatim, values included.
 */
export function inventedCodeLines(code: string, records: string): string[] {
	const hay = squash(records);
	const out: string[] = [];
	for (const raw of code.split("\n")) {
		const line = squash(raw);
		if (line.replace(/[{}()[\];,'"`.…]/g, "").length < 4) continue;
		if (!hay.includes(line)) out.push(raw.trim());
	}
	return out;
}

function recordsText(findings: ReportFinding[]): string {
	return findings
		.flatMap((f) => [f.title, f.description, f.impact, f.evidence, f.verification.summary, f.remediation, ...f.references, ...f.facts.flatMap((x) => [x.title, x.detail, x.evidence])])
		.join("\n");
}

// ── model calls ─────────────────────────────────────────────────

interface Session {
	complete: Complete;
	system: string;
	calls: number;
	/** Call errors (no reply at all), for the notes. */
	errors: string[];
	transcript: TranscriptItem[];
}

/** One model call; the reply text, or the error that ended it. */
async function call(s: Session, stage: string, attempt: number, user: string): Promise<{ text: string; error?: Error }> {
	s.calls++;
	try {
		const text = await s.complete(s.system, user);
		return { text };
	} catch (error) {
		const e = error instanceof Error ? error : new Error(String(error));
		if (!(e instanceof TruncatedReplyError)) s.errors.push(e.message);
		s.transcript.push({ stage, attempt, promptChars: user.length, reply: "", error: e.message, problems: [] });
		return { text: "", error: e };
	}
}

interface Checked<T> {
	/** Usable value: present when the reply has no structure problem. */
	value?: T;
	/** Every problem, sent back to the model in the retry. */
	problems: string[];
}

/**
 * Ask once, and once more with the problems when the reply has any. The last usable value is returned
 * with the problems that remain in it; without a usable value, the problems of the last attempt.
 */
async function ask<T>(s: Session, stage: string, task: string, validate: (reply: Record<string, unknown>) => Checked<T>): Promise<Checked<T>> {
	let user = task;
	let best: Checked<T> | undefined;
	let last: Checked<T> = { problems: ["no reply"] };
	for (let attempt = 1; attempt <= 2; attempt++) {
		const r = await call(s, stage, attempt, user);
		if (r.error) last = { problems: [r.error.message] };
		else {
			try {
				last = validate(parseReply(r.text));
			} catch (error) {
				last = { problems: [(error as Error).message] };
			}
			s.transcript.push({ stage, attempt, promptChars: user.length, reply: r.text, problems: last.problems });
		}
		if (last.value !== undefined && (!best || last.problems.length <= best.problems.length)) best = last;
		if (last.value !== undefined && !last.problems.length) return last;
		user = retryMessage(last.problems, r.text, task);
	}
	return best ?? last;
}

// ── grouping ────────────────────────────────────────────────────

function groupTypeFromRecords(findings: ReportFinding[]): FindingType | undefined {
	const decided = findings.filter((f) => f.type.type).sort((a, b) => SEVERITY_RANK[a.severity]! - SEVERITY_RANK[b.severity]! || a.id - b.id);
	return decided[0]?.type.type;
}

function candidatesOf(findings: ReportFinding[]): FindingType[] {
	const set = new Set<FindingType>();
	for (const f of findings) if (!f.type.type) for (const c of f.type.candidates) set.add(c);
	return [...set];
}

/** Definitions of the candidate types of undecided findings, for the model's choice. */
function typeDefinitions(findings: ReportFinding[]): { type_definitions?: Record<string, string> } {
	const types = new Set<FindingType>();
	for (const f of findings) if (!f.type.type) for (const c of f.type.candidates) types.add(c);
	return types.size ? { type_definitions: Object.fromEntries([...types].map((t) => [t, TYPE_DEFINITIONS[t]])) } : {};
}

/** The type a group shows when neither the records nor the model decide (see fallbackType). */
function fallbackOf(findings: ReportFinding[]): FindingType {
	const first = findings.find((f) => !f.type.type);
	return first ? fallbackType(first.type) : "other";
}

/** Records-only grouping: one entry per finding; undecided types take their fallback (see fallbackType). */
function singletonGroups(input: ReportInput): Group[] {
	return input.findings.map((f) => ({
		findingIds: [f.id],
		contradictedBy: [],
		type: fallbackType(f.type),
		typeSource: f.type.type ? "records" : "fallback",
	}));
}

function validateGroups(input: ReportInput, reply: Record<string, unknown>): Checked<Group[]> {
	const structure: string[] = [];
	const minor: string[] = [];
	const byId = new Map(input.findings.map((f) => [f.id, f]));
	const dismissedIds = new Set(input.dismissed.map((d) => d.id));
	const raw = reply.groups;
	if (!Array.isArray(raw)) return { problems: ['"groups" must be a list'] };
	const seen = new Map<number, number>();
	const groups: Group[] = [];
	raw.forEach((g: any, i: number) => {
		const ids = Array.isArray(g?.finding_ids) ? g.finding_ids : undefined;
		if (!ids?.length || !ids.every((x: unknown) => Number.isInteger(x))) return void structure.push(`groups[${i}].finding_ids must be a non-empty list of finding ids`);
		for (const id of ids as number[]) {
			if (!byId.has(id)) structure.push(`groups[${i}] names finding ${id}, which is not in the input`);
			seen.set(id, (seen.get(id) ?? 0) + 1);
		}
		const members = (ids as number[]).map((id) => byId.get(id)).filter((f): f is ReportFinding => !!f);
		const reason = typeof g.reason === "string" ? g.reason.trim() : "";
		if (ids.length > 1 && !reason) structure.push(`groups[${i}] merges several findings and needs a reason`);
		if (reason) for (const p of sentenceIssues(reason, input.languageName ?? input.language, `groups[${i}].reason`)) (p.level === "structure" ? structure : minor).push(p.message);
		const contradicted = Array.isArray(g.contradicted_by) ? (g.contradicted_by as unknown[]).filter((x): x is number => Number.isInteger(x) && dismissedIds.has(x as number)) : [];
		for (const c of Array.isArray(g.contradicted_by) ? (g.contradicted_by as unknown[]) : [])
			if (!contradicted.includes(c as number)) minor.push(`groups[${i}].contradicted_by names ${String(c)}, which is not a dismissed finding`);
		let type = groupTypeFromRecords(members);
		let typeSource: Group["typeSource"] = "records";
		if (!type && members.length) {
			const candidates = candidatesOf(members);
			if (typeof g.type === "string" && (candidates as string[]).includes(g.type)) {
				type = g.type as FindingType;
				typeSource = "model";
			} else {
				// Without the model's choice the group takes the fallback, as without a model.
				minor.push(`groups[${i}] needs "type", one of: ${candidates.join(", ")}`);
				type = fallbackOf(members);
				typeSource = "fallback";
			}
		}
		groups.push({ findingIds: ids as number[], ...(ids.length > 1 && reason ? { reason } : {}), contradictedBy: contradicted, type: type ?? "other", typeSource });
	});
	for (const f of input.findings) {
		const n = seen.get(f.id) ?? 0;
		if (n === 0) structure.push(`finding ${f.id} is in no group`);
		if (n > 1) structure.push(`finding ${f.id} is in ${n} groups`);
	}
	return structure.length ? { problems: [...structure, ...minor] } : { value: groups, problems: minor };
}

// ── entries ─────────────────────────────────────────────────────

function deterministicEntry(group: Group, findings: ReportFinding[]): Omit<Entry, "number" | "title" | "problem" | "impact" | "evidence" | "remediation" | "stepsKind" | "steps" | "fallback" | "droppedCode" | "styleIssues"> {
	const sorted = [...findings].sort((a, b) => SEVERITY_RANK[a.severity]! - SEVERITY_RANK[b.severity]! || a.id - b.id);
	const verifiedOnes = findings.filter((f) => f.verification.status === "confirmed");
	const methods = [...new Set((verifiedOnes.length ? verifiedOnes : findings).map((f) => f.verification.method))];
	return {
		group,
		findings: [...findings].sort((a, b) => a.runId - b.runId || a.id - b.id),
		severity: sorted[0]!.severity,
		verified: verifiedOnes.length > 0,
		methods,
		cwes: [...new Set(findings.map((f) => f.cwe).filter((c): c is string => !!c))],
		locations: [...new Set(findings.flatMap((f) => f.locations))],
	};
}

export function orderEntries<T extends { severity: string; verified: boolean; findings: ReportFinding[] }>(entries: T[]): T[] {
	const first = (e: T) => e.findings.reduce((m, f) => (f.createdAt < m ? f.createdAt : m), "\uffff");
	return [...entries].sort(
		(a, b) => SEVERITY_RANK[a.severity]! - SEVERITY_RANK[b.severity]! || Number(b.verified) - Number(a.verified) || first(a).localeCompare(first(b)) || a.findings[0]!.id - b.findings[0]!.id,
	);
}

function fallbackText(findings: ReportFinding[]) {
	const pick = (k: "description" | "impact" | "evidence" | "remediation") => [...new Set(findings.map((f) => f[k].trim()).filter(Boolean))];
	return {
		title: findings[0]!.title,
		problem: pick("description"),
		impact: pick("impact"),
		evidence: pick("evidence"),
		remediation: pick("remediation"),
		stepsKind: "none" as const,
		steps: [],
	};
}

type Written = Pick<Entry, "title" | "problem" | "impact" | "evidence" | "remediation" | "stepsKind" | "steps" | "droppedCode">;

/**
 * One entry of the model's reply. Returns the usable text (absent when a structure problem remains)
 * and every problem by level. A code block that is not in the records is removed from its step.
 */
export function validateEntry(raw: any, findings: ReportFinding[], language: string, where: string): { value?: Written; issues: Issue[] } {
	const issues: Issue[] = [];
	const title = typeof raw?.title === "string" ? raw.title.trim() : "";
	issues.push(...titleIssues(title, language, `${where}.title`));
	const lists: Record<string, [number, number]> = { problem: [1, 2], impact: [1, 2], evidence: [1, 3], remediation: [1, 3] };
	const out: Record<string, string[]> = {};
	for (const [k, [min, max]] of Object.entries(lists)) {
		const v = strings(raw?.[k])?.filter(Boolean);
		if (!v || v.length < min) {
			issues.push(issue("structure", `${where}.${k} must be a list of ${min} to ${max} sentences`));
			continue;
		}
		if (v.length > max) issues.push(issue("style", `${where}.${k} has ${v.length} bullets; keep ${min} to ${max}`));
		v.forEach((t, i) => issues.push(...sentenceIssues(t, language, `${where}.${k}[${i}]`)));
		out[k] = v;
	}
	const kind = raw?.steps_kind;
	if (kind !== "reproduction" && kind !== "identification") issues.push(issue("structure", `${where}.steps_kind must be "reproduction" or "identification"`));
	const steps: Step[] = [];
	let droppedCode = 0;
	const records = recordsText(findings);
	if (!Array.isArray(raw?.steps) || raw.steps.length < 2 || raw.steps.length > 6) issues.push(issue("structure", `${where}.steps must hold 2 to 6 steps`));
	else
		(raw.steps as any[]).forEach((s, i) => {
			const text = typeof s?.text === "string" ? s.text.trim() : "";
			issues.push(...sentenceIssues(text, language, `${where}.steps[${i}].text`));
			const step: Step = { text };
			if (typeof s?.code === "string" && s.code.trim()) {
				const code = s.code.replace(/^\n+|\s+$/g, "");
				const invented = inventedCodeLines(code, records);
				if (invented.length) {
					issues.push(issue("code", `${where}.steps[${i}].code has lines that are not in the records (copy them verbatim, or leave code out): ${invented.slice(0, 2).map((l) => JSON.stringify(l.slice(0, 120))).join(", ")}`));
					droppedCode++;
				} else if (code.split("\n").length > 12) {
					issues.push(issue("code", `${where}.steps[${i}].code is longer than 12 lines`));
					droppedCode++;
				} else {
					step.code = code;
					if (typeof s.lang === "string" && /^[a-z0-9+#-]{1,15}$/i.test(s.lang)) step.lang = s.lang.toLowerCase();
				}
			}
			steps.push(step);
		});
	const seenText = new Map<string, string>();
	for (const [k, v] of Object.entries(out))
		for (const t of v) {
			const key = t.replace(/\s+/g, " ").trim();
			if (seenText.has(key) && seenText.get(key) !== k) issues.push(issue("style", `${where}: the same sentence appears in ${seenText.get(key)} and ${k}`));
			seenText.set(key, k);
		}
	if (issues.some((i) => i.level === "structure")) return { issues };
	return {
		value: { title, problem: out.problem!, impact: out.impact!, evidence: out.evidence!, remediation: out.remediation!, stepsKind: kind, steps, droppedCode },
		issues,
	};
}

function writingInput(batch: Array<{ n: number; findings: ReportFinding[] }>) {
	return {
		groups: batch.map((b) => ({
			group: b.n,
			findings: b.findings.map((f) => ({
				id: f.id,
				run: f.runId,
				title: f.title,
				severity: f.severity,
				verification: f.verification,
				locations: f.locations,
				description: f.description,
				impact: f.impact,
				evidence: f.evidence,
				remediation: f.remediation,
				...(f.references.length ? { references: f.references } : {}),
				...(f.facts.length ? { supporting_facts: f.facts } : {}),
			})),
		})),
	};
}

interface Draft {
	n: number;
	findings: ReportFinding[];
}

interface WriteResult {
	written?: Written;
	/** Problems left in written (code and style), or the structure problems when nothing is usable. */
	issues: Issue[];
}

/**
 * Write the entries of one batch: ask once, then ask again for the groups whose entries still have
 * problems. When a reply is cut off at the output limit or holds no JSON, the batch is split in half
 * and each half is asked on its own, so one oversized reply does not lose every entry.
 */
async function writeBatch(s: Session, language: string, batch: Draft[], label: string): Promise<Map<number, WriteResult>> {
	const results = new Map<number, WriteResult>();
	let pending = batch;
	let previous = "";
	let problems: string[] = [];
	for (let attempt = 1; attempt <= 2 && pending.length; attempt++) {
		const task = fillTask(WRITING_TASK, writingInput(pending));
		const user = attempt === 1 ? task : retryMessage(problems, previous, task);
		const stage = `entries ${label}`;
		const r = await call(s, stage, attempt, user);
		let reply: Record<string, unknown> | undefined;
		let failure = r.error;
		if (!failure)
			try {
				reply = parseReply(r.text);
			} catch (error) {
				failure = error as Error;
				s.transcript.push({ stage, attempt, promptChars: user.length, reply: r.text, problems: [failure.message] });
			}
		if (failure || !reply) {
			const message = failure?.message ?? "no reply";
			const oversized = failure instanceof TruncatedReplyError || failure instanceof UnparsableReplyError;
			if (oversized && pending.length > 1) {
				const half = Math.ceil(pending.length / 2);
				for (const [part, name] of [
					[pending.slice(0, half), `${pending[0]!.n}-${pending[half - 1]!.n}`],
					[pending.slice(half), `${pending[half]!.n}-${pending[pending.length - 1]!.n}`],
				] as const)
					for (const [n, w] of await writeBatch(s, language, part, name)) results.set(n, w);
				return results;
			}
			for (const b of pending) if (!results.get(b.n)?.written) results.set(b.n, { issues: [issue("structure", message)] });
			problems = [message];
			previous = r.text;
			continue;
		}
		const list = Array.isArray(reply.entries) ? (reply.entries as any[]) : undefined;
		const all: string[] = [];
		for (const b of pending) {
			const raw = list?.find((e) => e?.group === b.n);
			const v: { value?: Written; issues: Issue[] } = raw ? validateEntry(raw, b.findings, language, `entry for group ${b.n}`) : { issues: [issue("structure", list ? `group ${b.n} has no entry` : '"entries" must be a list')] };
			const before = results.get(b.n);
			if (v.value && (!before?.written || v.issues.length <= before.issues.length)) results.set(b.n, { written: v.value, issues: v.issues });
			else if (!before?.written) results.set(b.n, { issues: v.issues });
			all.push(...messages(v.issues));
		}
		s.transcript.push({ stage, attempt, promptChars: user.length, reply: r.text, problems: all });
		pending = pending.filter((b) => results.get(b.n)!.issues.length > 0);
		problems = pending.flatMap((b) => messages(results.get(b.n)!.issues));
		previous = r.text;
	}
	return results;
}

// ── summary ─────────────────────────────────────────────────────

function validateSummary(reply: Record<string, unknown>, count: number, language: string): Checked<{ summary: string[]; priorities: string[] }> {
	const structure: string[] = [];
	const minor: string[] = [];
	const summary = strings(reply.summary)?.filter(Boolean);
	const priorities = strings(reply.priorities)?.filter(Boolean);
	if (!summary || summary.length < 1) structure.push('"summary" must be a list of 2 to 4 sentences');
	else if (summary.length < 2 || summary.length > 4) minor.push('"summary" must be a list of 2 to 4 sentences');
	if (!priorities || (count > 0 && priorities.length < 1)) structure.push(`"priorities" must be a list of ${count ? "1" : "0"} to 3 sentences`);
	else if (priorities.length > 3) minor.push(`"priorities" must be a list of ${count ? "1" : "0"} to 3 sentences`);
	for (const [k, v] of [["summary", summary], ["priorities", priorities]] as const)
		v?.forEach((t, i) => {
			for (const p of sentenceIssues(t, language, `${k}[${i}]`)) (p.level === "structure" ? structure : minor).push(p.message);
			for (const m of t.matchAll(/(\d+)\s*번|entr(?:y|ies)\s+(\d+)/gi)) {
				const n = Number(m[1] ?? m[2]);
				if (n < 1 || n > count) structure.push(`${k}[${i}] refers to entry ${n}, which does not exist`);
			}
		});
	return structure.length ? { problems: [...structure, ...minor] } : { value: { summary: summary!, priorities: priorities! }, problems: minor };
}

export function fallbackSummary(input: ReportInput, entries: Entry[]): { summary: string[]; priorities: string[] } {
	const ko = input.language === "ko";
	const runs = input.runs.length;
	if (!entries.length)
		return {
			summary: [ko ? `완료된 점검 ${runs}회의 기록을 정리했습니다.` : `This report covers ${runs} completed review run(s).`, ko ? "점검한 범위에서 보고된 약점이 없습니다." : "No weakness was reported within the reviewed scope."],
			priorities: [],
		};
	return {
		summary: [
			ko ? `완료된 점검 ${runs}회에서 기록된 발견 사항을 ${entries.length}개 항목으로 정리했습니다.` : `This report consolidates the findings of ${runs} completed review run(s) into ${entries.length} entries.`,
			ko ? `가장 심각한 항목은 1번입니다.` : "The most serious issue is entry 1.",
		],
		priorities: [ko ? `1번 항목부터 조치해야 합니다.` : `Entry 1 should be fixed first.`],
	};
}


const SEVERITY_WORDS = {
	ko: { critical: "심각", high: "높음", medium: "중간", low: "낮음", info: "정보" },
	en: { critical: "critical", high: "high", medium: "medium", low: "low", info: "info" },
} as const;
const VERIFICATION_WORDS = { ko: { confirmed: "확인됨", likely: "가능성 높음" }, en: { confirmed: "confirmed", likely: "likely" } } as const;

const firstOf = (problems: string[], n = 3) => problems.slice(0, n).join("; ");

// ── orchestration ───────────────────────────────────────────────

export async function consolidate(input: ReportInput, complete: Complete | undefined, opts: ConsolidateOptions = {}): Promise<Consolidated> {
	// The language name drives the prompts and the sentence checks; input.language picks the built-in word tables.
	const language = input.languageName ?? input.language;
	const s: Session | undefined = complete ? { complete, system: reportSystemPrompt(language), calls: 0, errors: [], transcript: [] } : undefined;
	const notes: string[] = [];
	const byId = new Map(input.findings.map((f) => [f.id, f]));

	// 1. grouping
	let groups: Group[];
	let groupingFallback = false;
	if (!input.findings.length) groups = [];
	else if (!s) {
		groups = singletonGroups(input);
		groupingFallback = true;
	} else {
		opts.onProgress?.(`grouping ${input.findings.length} findings`);
		const grouping = {
			findings: input.findings.map((f) => ({
				id: f.id,
				run: f.runId,
				title: f.title,
				severity: f.severity,
				type: f.type.type ?? null,
				...(f.type.type ? {} : { type_candidates: f.type.candidates }),
				category: f.category,
				cwe: f.cwe,
				verification: f.verification.status,
				locations: f.locations,
				description: f.description.slice(0, 400),
			})),
			dismissed: input.dismissed.map((d) => ({ id: d.id, run: d.runId, title: d.title, reason: d.reason.slice(0, 300) })),
			...typeDefinitions(input.findings),
		};
		const r = await ask(s, "grouping", fillTask(GROUPING_TASK, grouping), (reply) => validateGroups(input, reply));
		if (r.value) {
			groups = r.value;
			if (r.problems.length) notes.push(`grouping (accepted): ${firstOf(r.problems)}`);
		} else {
			groups = singletonGroups(input);
			groupingFallback = true;
			notes.push(`grouping: ${firstOf(r.problems)}`);
		}
	}

	// 2. entries in report order
	const drafts = orderEntries(groups.map((g) => deterministicEntry(g, g.findingIds.map((id) => byId.get(id)!))));
	const results = new Map<number, WriteResult>();
	if (s && drafts.length) {
		const size = Math.max(1, opts.batchSize ?? 8);
		for (let start = 0; start < drafts.length; start += size) {
			const batch = drafts.slice(start, start + size).map((d, i) => ({ n: start + i + 1, findings: d.findings }));
			opts.onProgress?.(`writing entries ${start + 1}-${start + batch.length} of ${drafts.length}`);
			for (const [n, w] of await writeBatch(s, language, batch, `${start + 1}-${start + batch.length}`)) results.set(n, w);
		}
	}
	const entries: Entry[] = drafts.map((d, i) => {
		const r = results.get(i + 1);
		if (r?.written)
			return { ...d, number: i + 1, ...r.written, fallback: false, styleIssues: r.issues.filter((x) => x.level === "style").map((x) => x.message) };
		const structural = (r?.issues ?? []).filter((x) => x.level === "structure");
		const reason = s ? (structural[0]?.message ?? r?.issues[0]?.message ?? "no reply") : undefined;
		if (reason) notes.push(`entry ${i + 1}: ${firstOf(messages(structural.length ? structural : (r?.issues ?? [])), 2) || reason}`);
		return { ...d, number: i + 1, ...fallbackText(d.findings), droppedCode: 0, fallback: true, ...(reason ? { fallbackReason: reason } : {}), styleIssues: [] };
	});
	for (const e of entries) if (e.droppedCode) notes.push(`entry ${e.number}: ${e.droppedCode} code block(s) left out (not found in the records)`);

	// 3. summary
	let summary: { summary: string[]; priorities: string[] } | undefined;
	if (s) {
		opts.onProgress?.("writing the summary");
		const r = await ask(
			s,
			"summary",
			fillTask(SUMMARY_TASK, {
				// Severity and verification in the report's own words, so the summary uses the same terms as the tables.
				entries: entries.map((e) => ({ number: e.number, title: e.title, severity: SEVERITY_WORDS[input.language][e.severity], verification: VERIFICATION_WORDS[input.language][e.verified ? "confirmed" : "likely"], locations: e.locations.slice(0, 4) })),
				runs: input.runs.map((r) => ({ run: r.id, request: r.request.slice(0, 500), modes: r.modes, out_of_scope: r.outOfScope })),
				counts: Object.fromEntries((["critical", "high", "medium", "low", "info"] as const).map((sev) => [SEVERITY_WORDS[input.language][sev], entries.filter((e) => e.severity === sev).length])),
			}),
			(reply) => validateSummary(reply, entries.length, language),
		);
		summary = r.value;
		if (!summary) notes.push(`summary: ${firstOf(r.problems)}`);
		else if (r.problems.length) notes.push(`summary (accepted): ${firstOf(r.problems)}`);
	}
	if (s?.errors.length) notes.unshift(`model errors: ${[...new Set(s.errors)].slice(0, 3).join("; ")}`);
	const fallback = summary ?? fallbackSummary(input, entries);
	return {
		language: input.language,
		entries,
		summary: fallback.summary,
		priorities: fallback.priorities,
		summaryFallback: !summary,
		groupingFallback,
		notes,
		modelCalls: s?.calls ?? 0,
		transcript: s?.transcript ?? [],
	};
}
