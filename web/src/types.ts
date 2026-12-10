// Shapes of the API answers (src/web/api.ts).
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Meta {
	cwd: string;
	version: string;
	has_records: boolean;
	live_run: number | null;
	default_run: number | null;
	read_only: boolean;
}

export interface RunSummary {
	id: number;
	request: string;
	status: string;
	created_at: string;
	ended_at: string | null;
	/** Set while the run is paused; paused_ms is the time paused before (not run time). */
	paused_at?: string | null;
	paused_ms?: number;
	/** Auto mode: requests nobody answers in time are answered by a reviewer model. */
	auto?: boolean;
	/** Stretches that are not run time: ended pauses and the time before a continuation. */
	gaps?: Array<[string, string]>;
	/** The times the run was reopened with /security-review continue. */
	continuations?: Array<{ at: string; message: string; previous_status: string; confirmed: boolean; goal_ids: number[] }>;
	end_reason: string | null;
	severity: Record<Severity, number>;
}

export interface RunStatus {
	run: RunSummary;
	enforcement: { sandbox: "enforced" | "disabled" | null; sandbox_reason: string | null; policy_version: number | null; http_inspection: boolean; refused: number };
	counts: { running: number; queued: number; attention: number; critical_high: number };
	/** "provider/model id" of the planner's latest reply and of the workers running now (or the last to run); a model chosen since then is shown instead. */
	models: { planner: string | null; front?: string | null; workers: string[] };
	/** Why the run is paused (null when it is not): `failure` when the model API failed and opencode-security paused it. */
	pause: { reason: string; failure: boolean; at: string } | null;
	/** What waits for the user's answer in opencode (a question, rules to approve): open calls, and requests of the planner (negative ids). */
	waiting: Array<{ id: number; tool: string; actor: string; intent_id: number | null; summary: string; at: string }>;
}

export interface FindingItem {
	id: number;
	title: string;
	state: "reported" | "duplicate" | "dismissed";
	severity: Severity;
	category: string;
	cwe: string | null;
	verification_status: "confirmed" | "likely";
	verification_method: string;
	from_intent: number | null;
	disputed_by: number[];
	affected: Array<{ id: number; kind: string; name: string }>;
	created_at: string;
	updated_at: string;
}

export interface FindingList {
	run_id: number;
	severity: Record<Severity, number>;
	findings: FindingItem[];
}

export interface FindingDetail {
	id: number;
	run_id: number;
	title: string;
	state: FindingItem["state"];
	severity: Severity;
	category: string;
	cwe: string | null;
	verification: { status: "confirmed" | "likely"; method: string; summary: string };
	from_intent: number | null;
	proves_goals: number[];
	affected: Array<{ id: number; kind: string; name: string; locator: string }>;
	triage: { state: string; duplicate_of: number | null; reason: string | null; at: string | null } | null;
	disputes: Array<{ fact_id: number; reason: string | null }>;
	description: string;
	impact: string;
	evidence: string;
	remediation: string;
	references: string[];
	artifact_paths: string[];
	author: string;
	created_at: string;
	updated_at: string;
}

export interface IntentBrief {
	id: number;
	title: string;
	state: string;
	method: string | null;
	created_at: string;
	started_at: string | null;
	ended_at: string | null;
	attention: boolean;
	summary: string | null;
	/** Findings this intent reported, with the worst severity among them. */
	findings?: { count: number; worst: Severity } | null;
}

export interface MapNode {
	id: number;
	kind: string;
	category: string;
	name: string;
	parent_id: number | null;
	severity: Severity | null;
	facts: number;
	intents: number[];
	active: boolean;
	examined: boolean;
	finding: { id: number; title: string; severity: Severity } | null;
	findings: Array<{ id: number; title: string; severity: Severity }>;
}

export interface Usage {
	input: number;
	output: number;
	cacheRead: number;
	cacheWrite: number;
	cost: number;
	turns: number;
}

export interface UsageShare extends Usage {
	/** "front": the user's opencode session, which scopes the run and answers the user while the planner's rounds run. */
	actor: "front" | "planner" | "worker";
	intent_id: number | null;
	title: string | null;
	live: boolean;
	updated_at: string | null;
}

export interface Overview {
	run: RunSummary & { scope_confirmed_at: string | null };
	targets: Array<{ kind: string; locator: string }>;
	goals: Array<{ id: number; title: string; state: string }>;
	intents: IntentBrief[];
	facts: { total: number; times: string[] };
	findings: { severity: Record<Severity, number>; times: Array<{ id: number; at: string; severity: Severity; intent: number | null }>; confirmed: number; likely: number };
	usage: {
		recorded: boolean;
		total: Usage;
		planner: Usage;
		/** The front session's replies; absent or zero in runs recorded before it was counted apart. */
		front?: Usage;
		workers: Usage;
		/** Most expensive first; a running worker with no reply yet is listed at zero. */
		shares: UsageShare[];
		/** Running workers whose count moves after each reply. */
		live: number;
		updated_at: string | null;
	};
	components: { nodes: MapNode[]; edges: Array<{ src: number; dst: number; rel: string }> };
	activity: { recorded: boolean; commands: number; running: number; errors: number };
	confidence: Record<Severity, { confirmed: number; likely: number; disputed: number }>;
	weakness: Array<{ category: string; /** The family the category is counted under (src/report/types.ts). */ family: string; count: number; cwes: Array<{ cwe: string | null; name: string | null; severities: Severity[] }> }>;
	top: Array<{ id: number; title: string; severity: Severity; cwe: string | null; verification_status: "confirmed" | "likely"; disputed: boolean }>;
	attention: Array<{ kind: string; tone: "red" | "yellow"; text: string; at: string; finding?: number; intent?: number }>;
	coverage: { mapped: number; examined: number; with_findings: number };
}

export interface ActivityItem {
	key: string;
	source: "activity" | "event";
	id: number;
	at: string;
	/** "front": the user's opencode session (it scopes the run and answers the user); "planner": the planner's rounds. */
	actor: "planner" | "worker" | "user" | "system" | "front";
	intent_id: number | null;
	kind: string;
	tool: string | null;
	summary: string;
	detail: string | null;
	state: "running" | "ok" | "error" | "aborted" | null;
	ended_at: string | null;
	duration_ms: number | null;
	node_id: number | null;
	finding?: { id: number; title: string; state: string; severity: Severity; cwe: string | null; verification_status: string } | null;
}

export interface ActivityPage {
	run_id: number;
	recorded: boolean;
	items: ActivityItem[];
	more: boolean;
	cursor: string;
}

export interface ConstraintRule {
	id: string;
	effect: "allow" | "deny";
	action: "net.connect" | "http.request" | "browser.use" | "ghidra.use";
	host: string | null;
	cidr: string | null;
	ports: string | null;
	methods: string[] | null;
	paths: string[] | null;
	note: string | null;
	disabled: boolean;
	/** New in this version, compared with the one before. */
	added: boolean;
	refused: number;
}

export interface Refusal {
	id: number;
	actor: "planner" | "worker";
	intent: { id: number; title: string } | null;
	action: "net.connect" | "http.request" | "browser.use" | "ghidra.use" | "sandbox";
	target: string;
	rule_id: string | null;
	policy_version: number | null;
	reason: string;
	first_at: string;
	last_at: string;
	count: number;
}

export interface Constraints {
	enforcement: { sandbox: "enforced" | "disabled" | null; reason: string | null; upstream: string | null };
	policy: { version: number; approved_at: string; inspection: boolean; rules: ConstraintRule[]; advisories: Array<{ text: string; on: boolean }> } | null;
	default_refused: number;
	versions: Array<{ version: number; approved_at: string; reason: string; method: string; changes: string[] }>;
	inspection_notes: string[];
	refused: Refusal[];
}

export interface RefusalDetail extends Refusal {
	parts: { method?: string; host?: string; port?: number; path?: string };
	decided_by: { id: string; effect: string; text: string; note: string | null } | null;
	closest: Array<{ id: string; effect: string; text: string; why: string }>;
	suggestion: string | null;
	commands: Array<{ id: number; summary: string; detail: string | null; state: string | null; at: string }>;
}

/** A question that waits for the user, as the question window shows it (src/core/asks.ts Ask). */
export interface AskRule extends Pick<ConstraintRule, "effect" | "action" | "host" | "cidr" | "ports" | "methods" | "paths" | "note"> {
	off?: boolean;
	change?: "added" | "removed";
}

export interface Ask {
	id: number;
	state: "pending" | "answered";
	at: string;
	answered_at: string | null;
	/** Where it was answered: web | tui | cli | form | auto. */
	via: string | null;
	answer: { label: string | null; reason?: string } | null;
	/** Auto mode: when the question is answered automatically unless someone answers first. */
	auto_at?: string;
	who: string;
	run_id: number | null;
	title: string;
	lead?: string;
	text?: string;
	facts?: Array<[string, string]>;
	rules?: AskRule[];
	all_rules?: AskRule[];
	advisories?: string[];
	warnings?: string[];
	note?: string;
	choices: Array<{ label: string; description?: string; tone?: "danger" | "quiet" }>;
	primary: number;
	stack: boolean;
	feedback?: { choice: number; prompt: string; required: boolean };
	step?: [number, number];
}
