// The Activity conversation of the Overview (docs/web-ui/DESIGN.md §5.4, docs/DESIGN.md §30): what
// the planner and each worker said and ran, with the records they wrote, in time order. Read in pages;
// on every change notice only what is new or changed since the last cursor is fetched.
import { Fragment } from "preact";
import { memo } from "preact/compat";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { dataVersion, getJson, type HttpError, useStore } from "./client.ts";
import { Callout, FencedBlock, Highlight, Icon, Inline, SeverityBadge, Spinner, StatusTag, useTick } from "./components.tsx";
import { Dropdown } from "./dropdown.tsx";
import { fences, OUTPUT } from "./highlight.ts";
import { clock, SEVERITY_NAME } from "./format.ts";
import { href, onLink } from "./router.ts";
import type { ActivityItem, ActivityPage, IntentBrief, Severity } from "./types.ts";

export type Channel = "all" | "planner" | number;

interface Feed {
	run: number;
	items: ActivityItem[];
	cursor: string;
	more: boolean;
	recorded: boolean;
}

const order = (a: ActivityItem, b: ActivityItem) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.key < b.key ? -1 : a.key > b.key ? 1 : 0);

function merge(items: ActivityItem[], incoming: ActivityItem[]): ActivityItem[] {
	if (!incoming.length) return items;
	// The usual case on a live run: only new items, all after the last one held (an item's time does not
	// change, so one that sorts after the last cannot be held already). They are added at the end.
	const sorted = [...incoming].sort(order);
	const last = items[items.length - 1];
	if (!last || order(last, sorted[0]!) < 0) return items.concat(sorted);
	const byKey = new Map(items.map((i) => [i.key, i]));
	for (const i of incoming) byKey.set(i.key, i);
	return [...byKey.values()].sort(order);
}

/** The run's conversation, kept up to date. */
function useFeed(runId: number) {
	const version = useStore(dataVersion);
	const [feed, setFeed] = useState<Feed | undefined>();
	const [error, setError] = useState<HttpError | undefined>();
	const current = useRef<Feed | undefined>(undefined);
	const busy = useRef(false);
	const again = useRef(false);
	current.current = feed?.run === runId ? feed : undefined;

	useEffect(() => {
		setFeed(undefined);
		setError(undefined);
		let gone = false;
		getJson<ActivityPage>(`/api/runs/${runId}/activity`, false).then(
			(p) => !gone && setFeed({ run: runId, items: p.items, cursor: p.cursor, more: p.more, recorded: p.recorded }),
			(e: HttpError) => !gone && setError(e),
		);
		return () => {
			gone = true;
		};
	}, [runId]);

	useEffect(() => {
		const pull = async () => {
			const f = current.current;
			if (!f) return;
			if (busy.current) {
				again.current = true;
				return;
			}
			busy.current = true;
			try {
				const p = await getJson<ActivityPage>(`/api/runs/${runId}/activity?since=${f.cursor}`, false);
				setFeed((prev) => (prev && prev.run === runId ? { ...prev, items: merge(prev.items, p.items), cursor: p.cursor, recorded: prev.recorded || p.recorded } : prev));
				setError(undefined);
			} catch (e) {
				setError(e as HttpError);
			} finally {
				busy.current = false;
				if (again.current) {
					again.current = false;
					void pull();
				}
			}
		};
		void pull();
	}, [version]);

	const earlier = async () => {
		const f = current.current;
		const first = f?.items[0];
		if (!f || !first) return;
		const p = await getJson<ActivityPage>(`/api/runs/${runId}/activity?before=${encodeURIComponent(`${first.at}|${first.source === "event" ? "e" : "a"}|${first.id}`)}`, false);
		setFeed((prev) => (prev && prev.run === runId ? { ...prev, items: merge(prev.items, p.items), more: p.more } : prev));
	};
	return { feed: current.current, error, earlier };
}

// ── what is shown ─────────────────────────────────────────────────

/**
 * Where an event goes in the conversation (DESIGN.md §5.5): a worker's start and end belong to its
 * own turn, records to the turn of whoever wrote them, run-level events are a quiet line of their own,
 * and events that only repeat something already shown are left out.
 */
type Role = "item" | "status" | "record" | "run" | "hidden";

const NOISE = new Set(["worker_sandbox_ready", "sandbox_enforced", "user_confirmation", "intent_outcome"]);
const RECORD_EVENTS = new Set(["fact_recorded", "finding_reported", "finding_state", "record_disputed", "revision_proposed", "components_upserted", "intent_added"]);
const STATUS_EVENTS = new Set(["intent_state", "intent_attention", "intent_steer"]);

function role(i: ActivityItem, recorded: boolean): Role {
	if (i.source === "activity") return "item";
	if (NOISE.has(i.kind) || / queued$/.test(i.summary)) return "hidden";
	// With command-level records, the tool call that caused these is already in the conversation.
	if (recorded && (i.kind === "intent_added" || i.kind === "components_upserted")) return "hidden";
	if (STATUS_EVENTS.has(i.kind) && i.intent_id !== null) return recorded && / started$/.test(i.summary) ? "hidden" : "status";
	if (RECORD_EVENTS.has(i.kind)) return "record";
	return "run";
}

function inChannel(i: ActivityItem, channel: Channel, r: Role): boolean {
	if (channel === "all") return true;
	if (channel === "planner") return r === "run" || i.intent_id === null || ((i.actor === "planner" || i.actor === "front") && i.source === "activity");
	return i.intent_id === channel;
}

type Turn =
	| { kind: "turn"; key: string; actor: ActivityItem["actor"]; intent: number | null; items: Array<{ i: ActivityItem; r: Role }>; mixed?: boolean }
	| { kind: "run"; key: string; item: ActivityItem };

/** Whose turn an item belongs to: a worker's own events and records go to that worker. */
function speakerOf(i: ActivityItem, r: Role): { actor: ActivityItem["actor"]; intent: number | null } {
	if (r === "status") return { actor: "worker", intent: i.intent_id };
	if (i.actor === "worker" || (i.actor === "system" && i.intent_id !== null)) return { actor: "worker", intent: i.intent_id };
	return { actor: i.actor === "system" ? "planner" : i.actor, intent: null };
}

const toolsOnly = (t: Turn | undefined): t is Extract<Turn, { kind: "turn" }> =>
	t?.kind === "turn" && t.actor === "worker" && t.items.every(({ i }) => i.source === "activity" && i.kind === "tool");

/**
 * In the All view, workers that run commands at the same time interleave one call at a time. Back to
 * back turns that hold only tool calls are merged into one box, each line marked with its worker.
 */
function mergeTools(list: Turn[]): Turn[] {
	const out: Turn[] = [];
	for (const t of list) {
		const last = out[out.length - 1];
		if (toolsOnly(t) && toolsOnly(last) && (last.mixed || last.intent !== t.intent)) {
			last.items.push(...t.items);
			last.mixed = true;
			continue;
		}
		out.push(t.kind === "turn" ? { ...t, items: [...t.items] } : t);
	}
	return out;
}

function turns(items: Array<{ i: ActivityItem; r: Role }>): Turn[] {
	const out: Turn[] = [];
	for (const x of items) {
		if (x.r === "run") {
			out.push({ kind: "run", key: x.i.key, item: x.i });
			continue;
		}
		const { actor, intent } = speakerOf(x.i, x.r);
		const last = out[out.length - 1];
		if (last?.kind === "turn" && last.actor === actor && last.intent === intent) last.items.push(x);
		else out.push({ kind: "turn", key: x.i.key, actor, intent, items: [x] });
	}
	return out;
}

function seconds(ms: number): string {
	if (ms < 1000) return `${(ms / 1000).toFixed(1)}s`;
	const s = Math.round(ms / 1000);
	return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
}

/** **bold** in text that holds no code, as elements. */
function bold(text: string, key: number): preact.JSX.Element {
	const out: Array<string | preact.JSX.Element> = [];
	const re = /\*\*([^*]+)\*\*/g;
	let at = 0;
	for (let m = re.exec(text); m; m = re.exec(text)) {
		if (m.index > at) out.push(text.slice(at, m.index));
		out.push(<strong key={m.index}>{m[1]}</strong>);
		at = re.lastIndex;
	}
	if (at < text.length) out.push(text.slice(at));
	return <Fragment key={key}>{out}</Fragment>;
}

/** `code` (components.tsx Inline) and **bold** inside a line, as elements; nothing else is interpreted. */
function inline(text: string): preact.JSX.Element {
	return <Inline text={text} plain={bold} />;
}

/**
 * What an agent said, with the Markdown agents write: paragraphs, headings, lists, bold, inline code,
 * and fenced code blocks. Built as elements from text, never as HTML; links stay text (the words may
 * come from a target).
 */
const Said = memo(function Said({ text }: { text: string }) {
	return (
		<div class="said">
			{fences(text.replace(/\r/g, "")).map((part, i) =>
				part.code ? <FencedBlock key={i} text={part.text} info={part.info} /> : <SaidProse key={i} text={part.text} />,
			)}
		</div>
	);
});

function SaidProse({ text }: { text: string }) {
	const blocks = text.split(/\n\s*\n/);
	return (
		<>
			{blocks.map((block, b) => {
				const lines = block.split("\n").filter((l) => l.trim());
				if (!lines.length) return null;
				if (lines.every((l) => /^\s*([-*]|\d+[.)])\s+/.test(l))) {
					const ordered = /^\s*\d/.test(lines[0]!);
					const items = lines.map((l, i) => <li key={i}>{inline(l.replace(/^\s*([-*]|\d+[.)])\s+/, ""))}</li>);
					return ordered ? <ol key={b}>{items}</ol> : <ul key={b}>{items}</ul>;
				}
				const head = /^#{1,6}\s+(.*)$/.exec(lines[0]!);
				if (head)
					return (
						<p key={b}>
							<strong>{inline(head[1]!)}</strong>
							{lines.slice(1).map((l, i) => (
								<span key={i}>
									<br />
									{inline(l)}
								</span>
							))}
						</p>
					);
				return (
					<p key={b}>
						{lines.map((l, i) => (
							<span key={i}>
								{i > 0 && <br />}
								{/^\s*([-*]|\d+[.)])\s+/.test(l) ? "• " : ""}
								{inline(l.replace(/^\s*([-*])\s+/, ""))}
							</span>
						))}
					</p>
				);
			})}
		</>
	);
}

/** opencode-security's own tools by what they do; other tools keep their names. */
const TOOL_NAME: Record<string, string> = {
	record_facts: "facts",
	report_finding: "finding",
	complete_intent: "complete",
	add_intents: "add intents",
	dispatch_intents: "dispatch",
	upsert_components: "components",
	set_finding_state: "triage",
	ask_user_question: "ask user",
	steer_intent: "steer",
	stop_intent: "stop",
	resume_intent: "resume",
	request_policy_approval: "ask rules",
	prove_goal: "prove goal",
	abandon_goal: "drop goal",
	judge_record: "judge",
	run_overview: "overview",
	get_worker_report: "report",
	get_assignment: "assignment",
	define_run: "define run",
	list_findings: "findings",
	list_facts: "facts",
	list_components: "components",
	get_node: "record",
	list_runs: "runs",
	search_history: "history",
	update_plan: "plan",
	request_user_login: "ask login",
};

/** Time since `from`, kept by its own clock: a running call's time moves without its turn rendering again. */
function Elapsed({ from }: { from: string }) {
	const now = useTick();
	return <>{seconds(Math.max(0, now - Date.parse(from)))}</>;
}

const ToolLine = memo(function ToolLine({ i, who }: { i: ActivityItem; who?: number | null }) {
	const [open, setOpen] = useState(false);
	const running = i.state === "running";
	const status = running ? <Elapsed from={i.at} /> : i.state === "error" ? "failed" : i.state === "aborted" ? "stopped" : seconds(i.duration_ms ?? 0);
	const canOpen = !!i.detail || i.summary.length > 60;
	return (
		<li class={`tool tool--${i.state ?? "ok"}${open ? " tool--open" : ""}${who !== undefined ? " tool--who" : ""}`}>
			<button type="button" class="tool__line" aria-expanded={canOpen ? open : undefined} disabled={!canOpen} onClick={() => setOpen(!open)}>
				{who !== undefined && <span class="tool__who num">#{who ?? "?"}</span>}
				<span class="tool__name" data-tip={i.tool ?? undefined} data-tip-clip>
					{TOOL_NAME[i.tool ?? ""] ?? i.tool}
				</span>
				<span class="tool__summary mono">{i.summary ? <Highlight text={i.summary} lang={i.tool === "bash" ? "shell" : null} /> : "\u00a0"}</span>
				<span class="tool__state small num">
					{running && <Spinner />}
					{status}
				</span>
			</button>
			{open && i.detail && (
				<div class="tool__more">
					{i.detail && (
						<pre class="mono tool__output">
							<Highlight text={i.detail} kinds={OUTPUT} />
						</pre>
					)}
				</div>
			)}
		</li>
	);
});

/** A record the speaker wrote. A finding is a card; facts, disputes, and the rest are a tag and a line. */
const RecordLine = memo(function RecordLine({ i }: { i: ActivityItem }) {
	if (i.kind === "finding_reported") {
		const m = /^finding #(\d+) \[(\w+)\] (.*)$/.exec(i.summary);
		const id = i.finding?.id ?? (m ? Number(m[1]) : undefined);
		const sev = (i.finding?.severity ?? m?.[2]) as Severity | undefined;
		if (id && sev && SEVERITY_NAME[sev]) {
			const ver = i.finding?.verification_status;
			return (
				<li>
					<a class="fcard" href={href({ view: "findings", id })} onClick={onLink}>
						<SeverityBadge severity={sev} />
						<span class="fcard__title">{i.finding?.title ?? m?.[3] ?? ""}</span>
						<span class="fcard__meta">
							<span>Finding #{id}</span>
							{i.finding?.cwe && <span class="cwe num">{i.finding.cwe}</span>}
							{ver && <span class={`tag tag--${ver}`}>{ver === "confirmed" ? "Confirmed" : "Likely"}</span>}
						</span>
					</a>
				</li>
			);
		}
	}
	let tag = "Record";
	let warn = false;
	let text = i.summary;
	let m: RegExpExecArray | null;
	if ((m = /^fact #(\d+): (.*)$/s.exec(i.summary))) [tag, text] = [`Fact #${m[1]}`, m[2]!];
	else if ((m = /^fact #(\d+) contradicts (finding|fact) #(\d+)/.exec(i.summary))) [tag, text, warn] = [`Disputes ${m[2] === "finding" ? "Finding" : "Fact"} #${m[3]}`, `Fact #${m[1]} contradicts ${m[2]} #${m[3]}`, true];
	else if ((m = /^finding #(\d+) (duplicate of (?:finding )?#\d+|dismissed)(?::\s*(.*))?$/s.exec(i.summary)))
		[tag, text] = [`Set aside #${m[1]}`, `${m[2]!.charAt(0).toUpperCase()}${m[2]!.slice(1)}${m[3] ? `: ${m[3]}` : ""}`];
	else if ((m = /^intent #(\d+) added: (.*)$/s.exec(i.summary))) [tag, text] = [`Intent #${m[1]}`, m[2]!];
	else if (i.kind === "components_upserted") tag = "Components";
	return (
		<li class="rec">
			<span class={`pill${warn ? " pill--warn" : ""}`}>{tag}</span>
			<span>{text}</span>
		</li>
	);
});

function speaker(t: Extract<Turn, { kind: "turn" }>, title: string | undefined, channel: Channel): { name: string; about?: string } {
	if (t.mixed) return { name: `Workers ${[...new Set(t.items.map(({ i }) => i.intent_id))].map((n) => `#${n}`).join(", ")}` };
	if (t.actor === "user") return { name: "You" };
	if (t.actor === "planner") return { name: "Planner" };
	if (t.actor === "front") return { name: "Front session" };
	return { name: `Worker #${t.intent ?? "?"}`, ...(channel === "all" && title !== undefined ? { about: title } : {}) };
}

/** A worker's end, attention, or steering, as a status word in its own turn (started is shown by the turn). */
const StatusLine = memo(function StatusLine({ i }: { i: ActivityItem }) {
	const text = i.summary.replace(/^intent #\d+ /, "");
	const m = /^([a-z][a-z ()]*?)(?::\s*(.*))?$/s.exec(text);
	const word = i.kind === "intent_attention" ? "needs attention" : (m?.[1] ?? text).trim();
	const rest = i.kind === "intent_attention" ? text.replace(/^needs attention:\s*/, "") : (m?.[2] ?? "");
	const tone = i.kind === "intent_attention" || /^(blocked|exhausted)$/.test(word) ? "likely" : /^done$/.test(word) ? "confirmed" : /^(failed|cancelled)$/.test(word) ? "failed" : "aside";
	return (
		<li class="status">
			<span class={`tag tag--${tone}`}>{word.charAt(0).toUpperCase() + word.slice(1)}</span>
			{rest && <span class="status__rest">{rest}</span>}
		</li>
	);
});

// Avatars (DESIGN.md §5.5): block icons on the logo's grid, light on dark. The planner is an org chart
// (one hands work to several); a worker is a prompt.
const PLANNER_ICON = [".........", "...###...", "...###...", "....#....", ".#######.", ".#.....#.", "###...###", "###...###", "........."];
const WORKER_ICON = [".........", ".........", ".........", "..#......", "...#.....", "..#..###.", ".........", ".........", "........."];

function BlockIcon({ rows }: { rows: string[] }) {
	return (
		<svg viewBox="0 0 18 18" fill="currentColor" shape-rendering="crispEdges" aria-hidden="true">
			{rows.flatMap((row, y) => [...row].map((c, x) => (c === "#" ? <rect key={`${x}.${y}`} x={x * 2} y={y * 2} width="2" height="2" /> : null)))}
		</svg>
	);
}

function Avatar({ kind, live = false }: { kind: "planner" | "worker"; live?: boolean }) {
	return (
		<span class={`avatar avatar--${kind}${live ? " avatar--live" : ""}`} aria-hidden="true">
			<BlockIcon rows={kind === "planner" ? PLANNER_ICON : WORKER_ICON} />
		</span>
	);
}

/** A call that waits for the user (a question, rules, a login): shown as the kind of answer it waits for, until answered. What it asks is in the question window, and in opencode. */
function WaitBox({ i }: { i: ActivityItem }) {
	const what: Record<string, string> = { ask_user_question: "Waiting for your answer", request_policy_approval: "Waiting for your approval", request_user_login: "Waiting for your login" };
	return (
		<div class="waitbox">
			<span class="waitbox__label">{what[i.tool ?? ""] ?? "Waiting for you"}</span>
			<span class="waitbox__note">Waiting for <Elapsed from={i.at} />.</span>
		</div>
	);
}

const WAITS = new Set(["ask_user_question", "request_policy_approval", "request_user_login"]);

/**
 * One speaker's turn. Given only what it shows (the worker's title, whether it runs), and the same turn
 * object while its items are the same (useStableTurns), so it renders again only when it changed.
 */
const TurnView = memo(function TurnView(props: { t: Extract<Turn, { kind: "turn" }>; title: string | undefined; running: boolean; channel: Channel; onChannel: (c: Channel) => void }) {
	const { t, title, running, channel, onChannel } = props;
	const who = speaker(t, title, channel);
	if (t.actor === "user")
		return (
			<div class="turn turn--user">
				<div class="turn__head">
					<span class="turn__name">You</span>
					<span class="turn__time small num">{clock(new Date(t.items[0]!.i.at))}</span>
				</div>
				{t.items.map(({ i }) => (
					<p key={i.key} class="turn__bubble">
						{i.detail}
					</p>
				))}
			</div>
		);
	// Consecutive tool calls are one block, like a terminal transcript.
	const groups: Array<{ key: string; kind: "say" | "tools" | "records" | "status" | "wait"; items: ActivityItem[] }> = [];
	for (const { i, r } of t.items) {
		const kind = r === "status" ? "status" : i.source === "event" ? "records" : i.kind === "say" ? "say" : i.state === "running" && WAITS.has(i.tool ?? "") ? "wait" : "tools";
		const last = groups[groups.length - 1];
		if (last && last.kind === kind && kind !== "say" && kind !== "wait") last.items.push(i);
		else groups.push({ key: i.key, kind, items: [i] });
	}
	const live = !t.mixed && t.actor === "worker" && t.intent !== null && running;
	return (
		<div class={`turn turn--${t.actor}`}>
			<Avatar kind={t.actor === "planner" || t.actor === "front" ? "planner" : "worker"} live={live} />
			<div class="turn__body">
				<div class="turn__head">
					{t.actor === "worker" && channel === "all" && t.intent !== null && !t.mixed ? (
						<button type="button" class="turn__name turn__name--link" onClick={() => onChannel(t.intent!)} data-tip="Show only this worker">
							{who.name}
						</button>
					) : (
						<span class="turn__name">{who.name}</span>
					)}
					{who.about && <span class="turn__about">{who.about}</span>}
					<span class="turn__time small num">{clock(new Date(t.items[0]!.i.at))}</span>
				</div>
				{groups.map((g) =>
					g.kind === "say" ? (
						<div key={g.key} class="turn__text">
							<Said text={g.items[0]!.detail ?? ""} />
						</div>
					) : g.kind === "wait" ? (
						<WaitBox key={g.key} i={g.items[0]!} />
					) : g.kind === "tools" ? (
						<ul key={g.key} class="tools">
							{g.items.map((i) => (
								<ToolLine key={i.key} i={i} {...(t.mixed ? { who: i.intent_id } : {})} />
							))}
						</ul>
					) : g.kind === "status" ? (
						<ul key={g.key} class="records">
							{g.items.map((i) => (
								<StatusLine key={i.key} i={i} />
							))}
						</ul>
					) : (
						<ul key={g.key} class="records">
							{g.items.map((i) => (
								<RecordLine key={i.key} i={i} />
							))}
						</ul>
					),
				)}
			</div>
		</div>
	);
});

/** What a run-level event is about, as the label of its line. */
function runLabel(i: ActivityItem): { label: string; tone: "" | "good" | "warn" } {
	if (i.kind === "policy_block" || i.kind === "policy_rejected") return { label: "Rules", tone: "warn" };
	if (i.kind.startsWith("policy")) return { label: "Rules", tone: "good" };
	if (i.kind === "goal_state") return { label: "Goal", tone: / met$/.test(i.summary) ? "good" : "" };
	if (i.kind === "scope_defined") return { label: "Scope", tone: "" };
	if (i.kind === "plan_updated") return { label: "Plan", tone: "" };
	if (i.kind === "run_status") return { label: "Run", tone: /completed/.test(i.summary) ? "good" : "" };
	return { label: "Event", tone: "" };
}

/** A run-level event (scope, rules, goals, run state): a labelled line with no speaker. */
const RunLine = memo(function RunLine({ i }: { i: ActivityItem }) {
	const { label, tone } = runLabel(i);
	const text = i.summary.charAt(0).toUpperCase() + i.summary.slice(1);
	return (
		<div class="runline">
			<span class={`runline__label${tone ? ` runline__label--${tone}` : ""}`}>{label}</span>
			<span class="runline__text">{text}</span>
			<span class="runline__time small num">{clock(new Date(i.at))}</span>
		</div>
	);
});

/** Running workers with no call open are thinking or writing. */
function Working({ intents, items, channel }: { intents: IntentBrief[]; items: ActivityItem[]; channel: Channel }) {
	const open = new Set(items.filter((i) => i.state === "running").map((i) => i.intent_id));
	const quiet = intents.filter((i) => i.state === "running" && !open.has(i.id) && (channel === "all" || channel === i.id));
	if (!quiet.length) return null;
	return (
		<div class="working" aria-live="off">
			<Avatar kind="worker" live />
			<span class="working__dots" aria-hidden="true">
				<span />
				<span />
				<span />
			</span>
			{quiet.map((i) => `Worker #${i.id}`).join(", ")} {quiet.length === 1 ? "is" : "are"} thinking
		</div>
	);
}

const sameTurn = (a: Turn, b: Turn): boolean => {
	if (a.kind === "run" || b.kind === "run") return a.kind === b.kind && (a as Extract<Turn, { kind: "run" }>).item === (b as Extract<Turn, { kind: "run" }>).item;
	return a.actor === b.actor && a.intent === b.intent && !!a.mixed === !!b.mixed && a.items.length === b.items.length && a.items.every((x, k) => x.i === b.items[k]!.i && x.r === b.items[k]!.r);
};

/** The turns, with each one that holds the same items as before given as the same object, so it is not rendered again. */
function useStableTurns(list: Turn[]): Turn[] {
	const last = useRef(new Map<string, Turn>());
	return useMemo(() => {
		const before = last.current;
		const out = list.map((t) => {
			const old = before.get(t.key);
			return old && sameTurn(old, t) ? old : t;
		});
		last.current = new Map(out.map((t) => [t.key, t]));
		return out;
	}, [list]);
}

/**
 * Items of the conversation that are put in the page at the end (DESIGN.md §5.5): earlier ones are held
 * and shown with "Show earlier activity" before older pages are asked for. A long run's pane stays light.
 */
const WINDOW_ITEMS = 400;
const size = (t: Turn) => (t.kind === "run" ? 1 : t.items.length);

export const ActivityPane = memo(function ActivityPane(props: { runId: number; live: boolean; intents: IntentBrief[]; channel: Channel; onChannel: (c: Channel) => void }) {
	const { runId, live, intents, channel, onChannel } = props;
	const { feed, error, earlier } = useFeed(runId);
	const scroller = useRef<HTMLDivElement>(null);
	const convo = useRef<HTMLDivElement>(null);
	const atBottom = useRef(true);
	const seen = useRef(0);
	const [unseen, setUnseen] = useState(0);
	const [loadingEarlier, setLoadingEarlier] = useState(false);
	const anchor = useRef<number | undefined>(undefined);
	const names = useMemo(() => new Map(intents.map((i) => [i.id, i])), [intents]);
	const items = feed?.items;
	const recorded = feed?.recorded ?? false;
	const visible = useMemo(() => (items ?? []).map((i) => ({ i, r: role(i, recorded) })).filter(({ i, r }) => r !== "hidden" && inChannel(i, channel, r)), [items, recorded, channel]);
	const all = useStableTurns(useMemo(() => (channel === "all" ? mergeTools(turns(visible)) : turns(visible)), [visible, channel]));

	// The window: as many turns from the end as WINDOW_ITEMS holds (more after "Show earlier activity").
	// While the reader is above the end, what arrives widens it, so the turns being read stay in place.
	const [, redraw] = useState(0);
	const budget = useRef(WINDOW_ITEMS);
	const counted = useRef<{ scope: string; total: number }>({ scope: "", total: 0 });
	const total = visible.length;
	const scope = `${runId}:${channel}`;
	if (counted.current.scope !== scope) budget.current = WINDOW_ITEMS;
	else if (total > counted.current.total && !atBottom.current) budget.current += total - counted.current.total;
	else if (atBottom.current && budget.current > WINDOW_ITEMS && total !== counted.current.total) budget.current = WINDOW_ITEMS;
	counted.current = { scope, total };
	let start = all.length;
	for (let held = 0; start > 0 && (held + size(all[start - 1]!) <= budget.current || start === all.length); ) held += size(all[--start]!);
	const shown = start ? all.slice(start) : all;

	// Follow the end while the reader is there; otherwise count what arrived below.
	useLayoutEffect(() => {
		const el = scroller.current;
		if (!el) return;
		if (anchor.current !== undefined) {
			el.scrollTop = el.scrollHeight - anchor.current;
			anchor.current = undefined;
		} else if (atBottom.current) el.scrollTop = el.scrollHeight;
		else if (visible.length > seen.current) setUnseen((n) => n + visible.length - seen.current);
		seen.current = visible.length;
	}, [visible.length, feed?.items, shown.length]);

	// A pane that was hidden (the narrow layout's Summary tab) or resized keeps its end in view.
	useEffect(() => {
		const el = scroller.current;
		if (!el || typeof ResizeObserver !== "function") return;
		let shownHeight = el.clientHeight;
		const ro = new ResizeObserver(() => {
			// A pane that comes back from display: none starts at the end, like a newly opened one.
			const revealed = shownHeight === 0 && el.clientHeight > 0;
			shownHeight = el.clientHeight;
			if (revealed) atBottom.current = true;
			if (atBottom.current) el.scrollTop = el.scrollHeight;
		});
		ro.observe(el);
		if (convo.current) ro.observe(convo.current);
		return () => ro.disconnect();
	}, []);

	useEffect(() => {
		atBottom.current = true;
		setUnseen(0);
		seen.current = 0;
		const el = scroller.current;
		if (el) el.scrollTop = el.scrollHeight;
	}, [channel, runId]);

	const onScroll = () => {
		const el = scroller.current!;
		if (!el.clientHeight) return;
		atBottom.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
		if (atBottom.current) setUnseen(0);
	};
	const toEnd = () => {
		const el = scroller.current!;
		el.scrollTo({ top: el.scrollHeight, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
		setUnseen(0);
	};
	const showEarlier = async () => {
		const el = scroller.current;
		if (el) anchor.current = el.scrollHeight - el.scrollTop;
		// Turns already held come first; older pages are asked for once all are shown.
		if (start > 0) {
			budget.current += WINDOW_ITEMS;
			redraw((n) => n + 1);
			return;
		}
		setLoadingEarlier(true);
		try {
			await earlier();
		} finally {
			setLoadingEarlier(false);
		}
	};

	const running = intents.filter((i) => i.state === "running");
	// Workers held by a pause keep their chip, without the spinner (DESIGN.md §5.5).
	const current = intents.filter((i) => i.state === "running" || i.state === "paused");
	const chip = (c: Channel, label: string, live = false) => (
		<button type="button" class="chip" aria-pressed={channel === c} onClick={() => onChannel(c)}>
			{live && <Spinner />}
			{label}
		</button>
	);
	// The worker list: running ones first, then the rest newest first; two lines each, as the run list.
	const rank = (s: string) => (s === "running" ? 2 : s === "paused" ? 1 : 0);
	const others = [...intents].sort((a, b) => rank(b.state) - rank(a.state) || b.id - a.id);
	const workerChannel = typeof channel === "number" ? channel : undefined;
	return (
		<section class="activity" aria-label="Activity">
			<header class="activity__head">
				<h2 class="activity__title">Activity</h2>
				<div class="activity__channels" role="group" aria-label="Show">
					{chip("all", "All")}
					{chip("planner", "Planner")}
					{current.map((i) => chip(i.id, `#${i.id}`, i.state === "running"))}
				</div>
				{others.length > 0 && (
					<Dropdown
						label="Worker"
						size="small"
						align="end"
						value={workerChannel !== undefined ? String(workerChannel) : ""}
						display={workerChannel !== undefined && !current.some((i) => i.id === workerChannel) ? `#${workerChannel}` : "Workers"}
						choices={others.map((i) => ({ value: String(i.id), label: `Worker #${i.id}`, detail: i.title, aside: <StatusTag kind="intent" status={i.state} label={i.state} /> }))}
						onChange={(v) => onChannel(Number(v))}
					/>
				)}
			</header>
			<div class="activity__scroll" ref={scroller} onScroll={onScroll} aria-live="off">
				{error && !feed && <Callout tone="error">The activity could not be read: {error.message}.</Callout>}
				{feed && !feed.recorded && (
					<p class="activity__note small">Command-level detail was not recorded for this run. The conversation is built from its record events.</p>
				)}
				{(feed?.more || start > 0) && (
					<button type="button" class="btn btn--tertiary btn--small activity__earlier" onClick={showEarlier} disabled={loadingEarlier}>
						{loadingEarlier ? "Loading" : "Show earlier activity"}
					</button>
				)}
				{feed && !visible.length && <p class="activity__note">{channel === "all" ? "Nothing has happened in this run yet." : "Nothing recorded for this channel yet."}</p>}
				<div class="convo" ref={convo}>
					{shown.map((t) => {
						if (t.kind === "run") return <RunLine key={t.key} i={t.item} />;
						const intent = t.intent !== null && !t.mixed ? names.get(t.intent) : undefined;
						return <TurnView key={t.key} t={t} title={intent?.title} running={intent?.state === "running"} channel={channel} onChannel={onChannel} />;
					})}
					{live && feed && <Working intents={intents} items={feed.items} channel={channel} />}
				</div>
			</div>
			{unseen > 0 && (
				<button type="button" class="btn btn--secondary btn--small activity__new" onClick={toEnd}>
					{unseen} new
					<Icon name="down" />
				</button>
			)}
		</section>
	);
});
