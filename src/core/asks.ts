// The question window of the web UI (docs/web-ui/DESIGN.md §7): every request that waits for the user
// (user_requests) is shown there as well as in the terminal UI, the terminal wrapper, or opencode's
// form, and the answer that comes first, from either place, is the answer. The window shows one
// question at a time: a request of several questions (ask_user) is one ask per question, and the
// answers given on the page before the last are kept in the request's payload (web_answers).
import type { Db } from "./db.ts";
import { transaction } from "./db.ts";
import { answerRequest, getRequest, requestsToShow, type UserRequest } from "./ext.ts";
import { getEnforcement, listPolicies } from "./policy-store.ts";
import { getLiveRun, getRun } from "./store.ts";
import { type Policy, type PolicyRule, ruleLine } from "../policy/policy.ts";

export interface AskChoice {
	label: string;
	description?: string;
	/** danger: cannot be undone or lowers protection. quiet: the way out ("Something else…", "Do not open"). */
	tone?: "danger" | "quiet";
}

/** A policy rule as the page draws it (the parts of the Constraints view's rows). */
export interface AskRule {
	effect: "allow" | "deny";
	action: string;
	host: string | null;
	cidr: string | null;
	ports: string | null;
	methods: string[] | null;
	paths: string[] | null;
	note: string | null;
	/** Switched off by the user in the control panel. */
	off?: boolean;
	change?: "added" | "removed";
}

/** What the page shows for a question. */
export interface AskView {
	who: string;
	run_id: number | null;
	title: string;
	lead?: string;
	/** Plain text, shown as written. */
	text?: string;
	facts?: Array<[string, string]>;
	rules?: AskRule[];
	/** The whole policy, one click away, when rules holds only what changes. */
	all_rules?: AskRule[];
	advisories?: string[];
	warnings?: string[];
	note?: string;
	choices: AskChoice[];
	/** The choice drawn as the affirmative button. */
	primary: number;
	/** One button per line (choices that need a sentence each). */
	stack: boolean;
	feedback?: { choice: number; prompt: string; required: boolean };
	step?: [number, number];
	/** Auto mode: when the question is answered automatically unless the user answers first. */
	auto_at?: string;
}

/**
 * How a request looks on the page, where it differs from its title, body and options. Stored in the
 * request's payload (payload.web) by the code that asks, when it knows better than the defaults.
 */
export interface AskWeb {
	who?: string;
	title?: string;
	lead?: string;
	/** Replaces the request's body; "" when the other fields say it all. */
	text?: string;
	facts?: Array<[string, string]>;
	rules?: AskRule[];
	allRules?: AskRule[];
	advisories?: string[];
	warnings?: string[];
	note?: string;
	/** Button labels, in the order of the request's options ("Stop and keep" for "Stop and keep the run (partial report)"). */
	labels?: string[];
	descriptions?: string[];
	danger?: number[];
	quiet?: number[];
	primary?: number;
	stack?: boolean;
	step?: [number, number];
	/** The choice whose answer is typed instead (its text becomes the answer). */
	feedback?: { choice: number; prompt: string; required?: boolean };
}

interface AskSpec {
	title: string;
	body: string;
	choices: string[];
	feedback?: { choice: number; prompt: string; required?: boolean };
	web?: AskWeb;
}

const LONG_LABEL = 26;
const TITLE_MAX = 110;
/** An ask's id is the request's id times this, plus the question's place in the request (ask_user asks at most 4). */
const STEPS = 10;
export const FEEDBACK_MAX_CHARS = 2000;
/** How long an answered question stays readable, so a page that had it open can say who answered. */
const ANSWERED_SHOWN_MS = 20_000;
const OTHER = "Something else…";

/**
 * A question written by a model, as the window's title: itself when short, else its first sentence
 * with the rest as the paragraph under it, else a plain title with the question as the text.
 */
export function askTitle(question: string, fallback: string): Pick<AskWeb, "title" | "lead" | "text"> {
	const q = question.trim();
	if (q.length <= TITLE_MAX && !q.includes("\n")) return { title: q, text: "" };
	const end = /[.?!](?=\s)/.exec(q);
	if (end && end.index < TITLE_MAX && !q.slice(0, end.index).includes("\n") && !q.slice(end.index + 1).includes("\n")) return { title: q.slice(0, end.index + 1), lead: q.slice(end.index + 1).trim(), text: "" };
	return { title: fallback, text: q };
}

function askView(spec: AskSpec, runId: number | null): AskView {
	const w = spec.web ?? {};
	const choices: AskChoice[] = spec.choices.map((c, i) => {
		const description = w.descriptions?.[i];
		const tone = w.danger?.includes(i) ? "danger" : w.quiet?.includes(i) ? "quiet" : undefined;
		return { label: w.labels?.[i] ?? c, ...(description ? { description } : {}), ...(tone ? { tone } : {}) };
	});
	const stack = w.stack ?? (choices.length > 3 || choices.some((c) => !!c.description || c.label.length > LONG_LABEL));
	const text = w.text ?? spec.body;
	const pick = <T>(v: T[] | undefined) => (v?.length ? v : undefined);
	const feedback = w.feedback ?? spec.feedback;
	return {
		who: w.who ?? "opencode-security",
		run_id: runId,
		title: w.title ?? spec.title,
		...(w.lead ? { lead: w.lead } : {}),
		...(text ? { text } : {}),
		...(pick(w.facts) ? { facts: w.facts } : {}),
		...(pick(w.rules) ? { rules: w.rules } : {}),
		...(pick(w.allRules) ? { all_rules: w.allRules } : {}),
		...(pick(w.advisories) ? { advisories: w.advisories } : {}),
		...(pick(w.warnings) ? { warnings: w.warnings } : {}),
		...(w.note ? { note: w.note } : {}),
		choices,
		primary: Math.min(Math.max(0, w.primary ?? 0), choices.length - 1),
		stack,
		...(feedback ? { feedback: { choice: feedback.choice, prompt: feedback.prompt, required: !!feedback.required } } : {}),
		...(w.step ? { step: w.step } : {}),
	};
}

export function askRule(r: PolicyRule, change?: "added" | "removed"): AskRule {
	return {
		effect: r.effect,
		action: r.action,
		host: r.host ?? null,
		cidr: r.cidr ?? null,
		ports: r.ports ?? null,
		methods: r.methods ?? null,
		paths: r.paths ?? null,
		note: r.note ?? null,
		...(r.disabled ? { off: true } : {}),
		...(change ? { change } : {}),
	};
}

/** The rules a new version adds and removes; empty when only advisories changed. */
function ruleChanges(previous: Policy, next: Policy): AskRule[] {
	const key = (r: PolicyRule) => ruleLine({ ...r, id: "", disabled: false });
	const before = new Set(previous.rules.map(key));
	const after = new Set(next.rules.map(key));
	return [...next.rules.filter((r) => !before.has(key(r))).map((r) => askRule(r, "added")), ...previous.rules.filter((r) => !after.has(key(r))).map((r) => askRule(r, "removed"))];
}

type Question = { question: string; header?: string; options: Array<{ label: string; description?: string }>; multiple?: boolean };

/** The answers the page gave to the first questions of an ask_user request. */
function webAnswers(req: UserRequest): string[][] {
	return Array.isArray(req.payload.web_answers) ? (req.payload.web_answers as string[][]) : [];
}

/** Which question of the request the page shows now: the first the page has no answer to. */
function currentStep(req: UserRequest): number {
	if (req.kind !== "questions") return 0;
	const n = ((req.payload.questions ?? []) as unknown[]).length;
	return Math.min(webAnswers(req).length, Math.max(0, n - 1));
}

/** The spec of a request's question at a step, as the page shows it. */
function requestSpec(db: Db, req: UserRequest, step: number): AskSpec {
	const web = (req.payload.web ?? {}) as AskWeb;
	if (req.kind === "questions") {
		const questions = (req.payload.questions ?? []) as Question[];
		const q = questions[step]!;
		const labels = q.options.map((o) => o.label);
		const scoping = getRun(db, req.run_id)?.status === "scoping";
		return {
			title: q.header || req.title,
			body: q.question,
			choices: [...labels, OTHER],
			feedback: { choice: labels.length, prompt: q.multiple ? "Your answer (name every one that applies):" : "Your answer:", required: true },
			web: {
				who: scoping ? "Scope" : "Security review",
				...askTitle(q.question, scoping ? "A question about the scope" : q.header || "A question"),
				descriptions: [...q.options.map((o) => o.description ?? ""), ""],
				quiet: [labels.length],
				stack: true,
				...(q.multiple ? { note: `More than one may apply: to give several, choose ${OTHER} and name them.` } : {}),
				...(questions.length > 1 ? { step: [step + 1, questions.length] as [number, number] } : {}),
				...web,
			},
		};
	}
	if (req.kind === "policy") {
		const policy = req.payload.policy as Policy;
		const version = Number(req.payload.version);
		const previous = listPolicies(db, req.run_id).find((v) => v.version === version - 1);
		const changes = previous ? ruleChanges(previous.policy, policy) : [];
		return {
			title: req.title,
			body: req.body,
			choices: ["Approve", "Reject"],
			feedback: { choice: 1, prompt: "What should change in the policy? (optional)" },
			web: {
				who: "Rules of engagement",
				title: `Approve policy version ${version}?`,
				lead: String(req.payload.reason ?? ""),
				text: "",
				// A new version shows what changes; the whole policy is one click away.
				...(changes.length ? { rules: changes, allRules: policy.rules.map((r) => askRule(r)) } : { rules: policy.rules.map((r) => askRule(r)) }),
				advisories: policy.advisories.filter((a) => !(policy.advisories_off ?? []).includes(a)),
				warnings: (req.payload.warnings ?? []) as string[],
				note: "An approved policy takes effect at once for every command of this run.",
				...web,
			},
		};
	}
	const options = (req.payload.options ?? []) as string[];
	const descriptions = (req.payload.descriptions ?? []) as string[];
	if (req.kind === "login") {
		const params = (req.payload.params ?? {}) as { name?: string; url?: string; reason?: string; check_url?: string };
		const disabled = getEnforcement(db, req.run_id)?.sandbox === "disabled";
		const policy = listPolicies(db, req.run_id).at(-1);
		const observe = options.length > 2;
		return {
			title: req.title,
			body: req.body,
			choices: options,
			web: {
				who: "Login",
				title: `Open a login window for "${params.name}"?`,
				lead: String(params.reason ?? ""),
				text: "",
				facts: [["Login page", String(params.url ?? "")], ...(params.check_url ? ([["Checked with", params.check_url]] as Array<[string, string]>) : []), ["Saved as", String(req.payload.state_file ?? "")]],
				note: `The window opens on the machine opencode runs on, and only you control it. ${
					disabled ? "This run has no sandbox: its connections are not restricted." : policy ? `Its connections follow policy v${policy.version}.` : ""
				} Choose Done in the next question when you have logged in.`,
				...(observe
					? {
							labels: ["Open, and let other hosts through", "Open with the policy's rules only", "Do not open"],
							descriptions: [
								"Hosts no rule covers (an identity provider, CDNs) are let through for this window only and recorded. Afterwards you are asked once which of them workers may reach.",
								"Such hosts are refused; the login may not complete.",
								"",
							],
							quiet: [2],
						}
					: { labels: ["Open the window", "Do not open"] }),
				...web,
			},
		};
	}
	// A decision: of the planner, or of opencode-security itself (stopping, deleting, the login window's questions).
	if (req.asked_by === "planner") {
		const question = String(req.payload.question ?? req.body);
		return {
			title: req.title,
			body: question,
			choices: [...options, OTHER],
			feedback: { choice: options.length, prompt: "Your answer:", required: true },
			web: { who: "The planner", ...askTitle(question, "The planner asks"), descriptions: [...descriptions, ""], quiet: [options.length], stack: true, ...web },
		};
	}
	return { title: req.title, body: req.body, choices: options, web: { ...(descriptions.some(Boolean) && !web.labels ? { descriptions } : {}), ...web } };
}

/** What the page shows for a request now: the question it waits for. */
function requestAsk(db: Db, req: UserRequest): Ask {
	const step = currentStep(req);
	const view = askView(requestSpec(db, req, step), req.run_id);
	const autoAt = typeof req.payload.auto_at === "string" ? req.payload.auto_at : undefined;
	return {
		id: req.id * STEPS + step,
		state: req.state === "answered" ? "answered" : "pending",
		at: req.created_at,
		answered_at: req.answered_at,
		via: req.via,
		answer: req.state === "answered" ? answerShown(req, view) : null,
		...view,
		...(req.state === "pending" && autoAt ? { auto_at: autoAt } : {}),
	};
}

/** The answer in the words of the buttons, and auto mode's reason. */
function answerShown(req: UserRequest, view: AskView): { label: string | null; reason?: string } {
	const a = req.answer ?? {};
	const reason = req.via === "auto" && a.reason ? { reason: String(a.reason) } : {};
	if (req.kind === "policy") return { label: a.approved === true ? "Approve" : "Reject", ...reason };
	if (req.kind === "questions") return { label: ((a.answers ?? []) as string[][]).map((x) => x.join(", ")).join(" / ") || null, ...reason };
	const choice = String(a.choice ?? "");
	const i = ((req.payload.options ?? []) as string[]).indexOf(choice);
	return { label: (i >= 0 ? view.choices[i]?.label : undefined) ?? (choice || null), ...reason };
}

/** A question as the page receives it (web/src/types.ts Ask). */
export interface Ask extends AskView {
	id: number;
	state: "pending" | "answered";
	at: string;
	answered_at: string | null;
	/** Where it was answered: web | tui | cli | form | auto. */
	via: string | null;
	answer: { label: string | null; reason?: string } | null;
}

/** What a page shows: requests waiting for the user, and those answered a moment ago. */
export function shownAsks(db: Db, now = Date.now()): Ask[] {
	const pending = requestsToShow(db, getLiveRun(db)?.id);
	const since = new Date(now - ANSWERED_SHOWN_MS).toISOString();
	const answered = (db.prepare("SELECT id FROM user_requests WHERE state = 'answered' AND answered_at >= ? ORDER BY id").all(since) as Array<{ id: number }>).map((r) => getRequest(db, r.id)!);
	return [...pending, ...answered].sort((a, b) => a.id - b.id).map((r) => requestAsk(db, r));
}

export class AskError extends Error {
	readonly code: "missing" | "settled" | "invalid";
	constructor(code: "missing" | "settled" | "invalid", message: string) {
		super(message);
		this.code = code;
	}
}

/**
 * Record the page's answer to a question. Returns false when the question was already settled
 * (answered in another place, or cancelled). Throws AskError for a question that does not exist, or
 * an answer it does not offer.
 */
export function answerAsk(db: Db, id: number, input: { choice: number; feedback?: string }): boolean {
	const req = getRequest(db, Math.floor(id / STEPS));
	if (!req || !Number.isInteger(id)) throw new AskError("missing", `question #${id} does not exist`);
	if (req.state !== "pending") return false;
	const step = id % STEPS;
	// Answered on another page meanwhile: this step is over.
	if (step !== currentStep(req)) return false;
	const view = askView(requestSpec(db, req, step), req.run_id);
	if (!Number.isInteger(input.choice) || input.choice < 0 || input.choice >= view.choices.length) throw new AskError("invalid", "choice is not one of the question's choices");
	const text = (input.feedback ?? "").trim();
	if (text.length > FEEDBACK_MAX_CHARS) throw new AskError("invalid", `the text is ${text.length} characters; at most ${FEEDBACK_MAX_CHARS} are taken`);
	const typed = view.feedback?.choice === input.choice;
	if (typed && view.feedback!.required && !text) throw new AskError("invalid", "this answer needs its text");
	if (req.kind === "policy") return answerRequest(db, req.id, input.choice === 0 ? { approved: true } : { approved: false, ...(text ? { feedback: text } : {}) }, "web");
	if (req.kind === "questions") {
		const questions = (req.payload.questions ?? []) as Question[];
		const answer = [typed ? text : questions[step]!.options[input.choice]!.label];
		const answers = [...webAnswers(req).slice(0, step), answer];
		if (answers.length === questions.length) return answerRequest(db, req.id, { answers }, "web");
		// Not the last question: kept until the last one is answered, unless the request is settled first.
		return transaction(db, () => {
			const r = db
				.prepare("UPDATE user_requests SET payload = json_set(payload, '$.web_answers', json(?)) WHERE id = ? AND state = 'pending' AND COALESCE(json_array_length(payload, '$.web_answers'), 0) = ?")
				.run(JSON.stringify(answers), req.id, step);
			return Number(r.changes) > 0;
		});
	}
	const options = (req.payload.options ?? []) as string[];
	const choice = typed ? text || options[input.choice] || "" : options[input.choice]!;
	return answerRequest(db, req.id, { choice, ...(typed ? { typed: true } : {}) }, "web");
}

/** Auto mode (docs/DESIGN.md §36): say on a request when it will be answered automatically (undefined: it will not be). */
export function setRequestAutoAt(db: Db, req: UserRequest, at: string | undefined): void {
	if ((req.payload.auto_at ?? undefined) === at) return;
	if (at) db.prepare("UPDATE user_requests SET payload = json_set(payload, '$.auto_at', ?) WHERE id = ? AND state = 'pending'").run(at, req.id);
	else db.prepare("UPDATE user_requests SET payload = json_remove(payload, '$.auto_at') WHERE id = ? AND state = 'pending'").run(req.id);
	req.payload.auto_at = at;
}
