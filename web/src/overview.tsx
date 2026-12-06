// The Overview (docs/web-ui/DESIGN.md §5.5): where the run stands for the person reviewing it, on the
// left; the Activity conversation on the right, from the top bar to the bottom of the window.
// Cards answer, in order: what was found and how bad, how well established, what needs a look, what
// kinds of weakness, how much was covered, which goals are met, where in the target, and how the work went.
import { createPortal, memo } from "preact/compat";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";
import { ActivityPane, type Channel } from "./activity.tsx";
import { Store, useResource, useStore } from "./client.ts";
import { Callout, SeverityBadge, Spinner, Statement, type StatementPart, StatusTag, useArrivals, useRises, useTick } from "./components.tsx";
import { categoryName, clock, duration, localTime, METHOD_NAME, plural, RUN_STATUS, runTime, SEVERITY_NAME } from "./format.ts";
import { FINDING_FAMILIES, type FindingFamily } from "../../src/report/types.ts";
import { href, onLink } from "./router.ts";
import { Sankey, type SankeyNode, type SankeyPath } from "./sankey.tsx";
import { ComponentTree, type Hover, NO_IDS } from "./tree.tsx";
import { type IntentBrief, type Overview, SEVERITIES, type Severity } from "./types.ts";

const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

/** A number that counts up to its value when it first appears. */
function useCount(target: number, ms = 700): number {
	const [shown, setShown] = useState(reduced() ? target : 0);
	const from = useRef(shown);
	useEffect(() => {
		if (reduced()) return setShown(target);
		const start = performance.now();
		const begin = from.current;
		let frame = 0;
		const step = (t: number) => {
			const p = Math.min(1, (t - start) / ms);
			const v = Math.round(begin + (target - begin) * (1 - (1 - p) ** 3));
			from.current = v;
			setShown(v);
			if (p < 1) frame = requestAnimationFrame(step);
		};
		frame = requestAnimationFrame(step);
		return () => cancelAnimationFrame(frame);
	}, [target]);
	return shown;
}

function Count({ n }: { n: number }) {
	return <>{useCount(n)}</>;
}

const LIVE = new Set(["scoping", "active", "needs_attention"]);

/** The view's statement (DESIGN.md §1.2): what was found and how much of it is serious. The run's state is on the line under it. */
export function statement(o: Overview, now: number): StatementPart[] {
	const r = o.run;
	const reported = SEVERITIES.reduce((n, s) => n + o.findings.severity[s], 0);
	const serious = o.findings.severity.critical + o.findings.severity.high;
	const worst: StatementPart = serious ? { hl: `${serious} critical or high`, tone: "bad" } : "none critical or high";
	// Reopened with /security-review continue and waiting for the user's confirmation (docs/DESIGN.md §32).
	if (r.status === "scoping" && r.continuations?.some((c) => !c.confirmed)) return ["Continuing the run,", "nothing new runs yet"];
	if (r.status === "scoping") return ["Scoping the run,", "nothing is tested before you approve"];
	if (r.status === "paused") return reported ? [`Paused at ${plural(reported, "finding")},`, worst] : ["Paused, no findings yet"];
	if (LIVE.has(r.status)) return reported ? [`${plural(reported, "finding")} so far,`, worst] : ["No findings yet"];
	const head = `${r.status === "aborted" ? "Stopped" : "Completed"} after ${runTime(r, now)},`;
	return reported ? [head, `${plural(reported, "finding")},`, worst] : [head, "no findings"];
}

/** The line under the statement: the run's state and, while it is live, how many workers run. */
function RunLine({ o }: { o: Overview }) {
	const running = o.intents.filter((i) => i.state === "running").length;
	if (o.run.status === "paused") {
		// Nothing runs while paused (DESIGN.md §5.5): who waits to go on, and how to go on.
		const held = o.intents.filter((i) => i.state === "paused").length;
		const queued = o.intents.filter((i) => i.state === "queued").length;
		return (
			<p class="ovhead__state">
				<StatusTag kind="run" status="paused" label="paused" />
				<span>
					{held ? (
						<>
							<b>{plural(held, "worker")}</b> {held === 1 ? "holds its" : "hold their"} place
						</>
					) : (
						"nothing running"
					)}
					{queued ? `, ${plural(queued, "intent")} queued` : ""}
				</span>
			</p>
		);
	}
	return (
		<p class="ovhead__state">
			<StatusTag kind="run" status={o.run.status} label={RUN_STATUS[o.run.status] ?? o.run.status} />
			{LIVE.has(o.run.status) && o.run.status !== "scoping" && (
				<span>
					{running ? (
						<>
							<b>{plural(running, "worker")}</b> running
						</>
					) : (
						"no worker running"
					)}
				</span>
			)}
		</p>
	);
}

/** Lines of the request shown before it is opened; an open request scrolls past about fourteen. */
const REQUEST_LINES = 2;

/**
 * The user's request: two lines, opened in place to read in full (DESIGN.md §5.5). The instructions
 * given with /security-review continue follow it in the same form, labelled "Continued", with when and
 * from what state.
 */
function Request({ text, label = "Request", note, id = "run-request" }: { text: string; label?: string; note?: string; id?: string }) {
	const ref = useRef<HTMLParagraphElement>(null);
	const [open, setOpen] = useState(false);
	const [long, setLong] = useState(false);
	const [copied, setCopied] = useState<"copied" | "failed" | undefined>();
	useLayoutEffect(() => {
		const el = ref.current;
		if (!el || open) return;
		const measure = () => setLong(el.scrollHeight > el.clientHeight + 1);
		measure();
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, [text, open]);
	useEffect(() => {
		if (!copied) return;
		const t = setTimeout(() => setCopied(undefined), 2000);
		return () => clearTimeout(t);
	}, [copied]);
	const lines = text.split("\n").length;
	const copy = () =>
		navigator.clipboard.writeText(text).then(
			() => setCopied("copied"),
			() => setCopied("failed"),
		);
	return (
		<div class={`req${open ? " req--open" : ""}${long && !open ? " req--long" : ""}`}>
			<span class="req__label">{label}</span>
			<p ref={ref} class="req__text" id={id} tabIndex={open ? 0 : undefined} onClick={long && !open ? () => setOpen(true) : undefined}>
				{text}
			</p>
			{note && !open && <span class="req__note">{note}</span>}
			{(long || open) && (
				<div class="req__foot">
					<button type="button" class="req__btn" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
						{open ? "Show less" : "Show all"}
						<svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
							<path d="M4.5 6.5 8 10l3.5-3.5" />
						</svg>
					</button>
					{open ? (
						<button type="button" class="req__btn req__btn--quiet" onClick={copy}>
							{copied === "copied" ? "Copied" : copied === "failed" ? "Copy failed" : "Copy"}
						</button>
					) : (
						lines > REQUEST_LINES && <span class="req__meta">{plural(lines, "line")}</span>
					)}
				</div>
			)}
		</div>
	);
}

/** The Findings view with filters already set: severity, verification, or search text. */
function findingsHref(q: { sev?: Severity; ver?: "confirmed" | "likely"; q?: string }): string {
	const base = href({ view: "findings" });
	const params = new URLSearchParams();
	if (q.sev) params.set("sev", q.sev);
	if (q.ver) params.set("ver", q.ver);
	if (q.q) params.set("q", q.q);
	const extra = params.toString();
	return extra ? `${base}${base.includes("?") ? "&" : "?"}${extra}` : base;
}

function Card(props: { title: string; note?: string; span: 5 | 6 | 7 | 12; children: preact.ComponentChildren; class?: string }) {
	return (
		<article class={`card card--${props.span}${props.class ? ` ${props.class}` : ""}`}>
			<header class="card__head">
				<h3 class="card__title">{props.title}</h3>
				{props.note && <span class="card__note">{props.note}</span>}
			</header>
			{props.children}
		</article>
	);
}

// ── findings: how bad, how far established, worst first ─────────────────

/**
 * One card for what a reviewer asks first (DESIGN.md §5.5): how many findings and how bad (the donut),
 * how many can be relied on and which still need a check (in words, by severity), and the findings
 * themselves worst first (three rows, then the list scrolls).
 */
const FindingsCard = memo(function FindingsCard({ o }: { o: Overview }) {
	const total = SEVERITIES.reduce((n, s) => n + o.findings.severity[s], 0);
	const R = 46;
	const C = 2 * Math.PI * R;
	const gap = total > 1 ? 3 : 0;
	// Each severity's arc: where it starts on the ring and how long it is.
	let turn = 0;
	const arcs = SEVERITIES.filter((s) => o.findings.severity[s]).map((s) => {
		const len = (o.findings.severity[s] / total) * C;
		const arc = { s, at: turn, len: Math.max(0.5, len - gap) };
		turn += len;
		return arc;
	});
	const confirmed = SEVERITIES.reduce((n, s) => n + o.confidence[s].confirmed, 0);
	const open = SEVERITIES.filter((s) => o.confidence[s].likely + o.confidence[s].disputed);
	const toCheck = total - confirmed;
	const count = o.top.length;
	const { list, height } = useRowsHeight(ATTENTION_ROWS, count, o.top.map((f) => `${f.id}${f.severity}`).join("|"));
	// A finding recorded while the page is open: its row comes in, and the counts it raised are lit.
	const arrived = useArrivals(
		o.top.map((f) => f.id),
		o.run.id,
	);
	// Lit until the ring that leaves a grown arc has faded.
	const risen = useRises({ ...o.findings.severity, total }, o.run.id, 1800);
	const scroll = count > ATTENTION_ROWS;
	return (
		<Card title="Findings" note="By severity" span={12} class="sumf">
			<div class="sumf__body">
				<svg viewBox="0 0 120 120" class="donut__chart" role="img" aria-label={`${total} findings by severity`}>
					<circle cx="60" cy="60" r={R} class="donut__track" />
					{arcs.map((arc, i) => (
						<circle key={arc.s} cx="60" cy="60" r={R} class={`donut__seg sevstroke--${arc.s}`} style={{ "--len": `${arc.len}`, "--rest": `${C}`, "--at": `${-arc.at}`, "--i": String(i) }} />
					))}
					{/* A finding recorded while the page is open: a ring leaves the arc of its severity and fades. */}
					{arcs
						.filter((arc) => risen.has(arc.s))
						.map((arc) => (
							<circle
								key={`${arc.s}:${o.findings.severity[arc.s]}`}
								cx="60"
								cy="60"
								r={R}
								class={`donut__pulse sevstroke--${arc.s}`}
								style={{ "--len": `${arc.len}`, "--rest": `${C}`, "--at": `${-arc.at}` }}
							/>
						))}
					<text x="60" y="64" class={`donut__n${total >= 100 ? " donut__n--long" : ""}${risen.has("total") ? " donut__n--up" : ""}`}>
						{/* Its own component: while it counts up, only the number renders again. */}
						<Count n={total} />
					</text>
					<text x="60" y="82" class="donut__of">
						{total === 1 ? "finding" : "findings"}
					</text>
				</svg>
				<ul class="donut__legend">
					{SEVERITIES.map((s) => (
						<li key={s} class={o.findings.severity[s] ? undefined : "donut__zero"}>
							<a href={findingsHref({ sev: s })} onClick={onLink}>
								<span class={`sq sevfill--${s}`} aria-hidden="true" />
								{SEVERITY_NAME[s]}
								<strong class={`num${risen.has(s) ? " count--up" : ""}`}>{o.findings.severity[s]}</strong>
							</a>
						</li>
					))}
				</ul>
				<div class="fcheck">
					{total ? (
						<>
							<p class="fcheck__fig num">
								{confirmed} <small>of {total} confirmed</small>
							</p>
							{toCheck ? (
								<>
									<p class="fcheck__lead num">{toCheck} need your check</p>
									<ul class="fcheck__list">
										{open.map((s) => {
											const c = o.confidence[s];
											return (
												<li key={s}>
													<a href={findingsHref({ sev: s, ...(c.disputed ? {} : { ver: "likely" as const }) })} onClick={onLink}>
														<span>{SEVERITY_NAME[s]}</span>
														<span class="num">{[c.likely ? `${c.likely} likely` : "", c.disputed ? `${c.disputed} disputed` : ""].filter(Boolean).join(" · ")}</span>
													</a>
												</li>
											);
										})}
									</ul>
								</>
							) : (
								<p class="fcheck__none">Every finding is confirmed.</p>
							)}
						</>
					) : (
						<p class="fcheck__none">Nothing to verify yet.</p>
					)}
				</div>
			</div>
			{count > 0 && (
				<>
					<div class="fworst__head">
						<span>Worst first</span>
						<a href={href({ view: "findings" })} onClick={onLink}>
							All {plural(count, "finding")} →
						</a>
					</div>
					<ul
						ref={list}
						class={`top fworst${scroll ? " top--scroll" : ""}`}
						style={height ? { maxHeight: `${height}px` } : undefined}
						tabIndex={scroll ? 0 : undefined}
						aria-label={scroll ? `${count} findings, worst first; scroll for the rest` : "Findings, worst first"}
					>
						{o.top.map((f) => (
							<li key={f.id} class={arrived.has(f.id) ? "row-in" : undefined}>
								<a class="top__row" href={href({ view: "findings", id: f.id })} onClick={onLink}>
									<SeverityBadge severity={f.severity} />
									<span class="top__title">{f.title}</span>
									<span class="top__meta">
										{f.cwe && <span class="cwe num">{f.cwe}</span>}
										<span class={`tag tag--${f.disputed ? "disputed" : f.verification_status}`}>{f.disputed ? "Disputed" : f.verification_status === "confirmed" ? "Confirmed" : "Likely"}</span>
									</span>
								</a>
							</li>
						))}
					</ul>
				</>
			)}
		</Card>
	);
});

// ── usage: cost, time, tokens ────────────────────────────────────────────

export function tokens(n: number): string {
	if (n >= 1e6) return `${(n / 1e6).toFixed(2)}M`;
	if (n >= 1e4) return `${Math.round(n / 1e3)}k`;
	if (n >= 1e3) return `${(n / 1e3).toFixed(1)}k`;
	return String(n);
}

export function dollars(n: number): string {
	return n > 0 && n < 0.01 ? "<$0.01" : `$${n.toFixed(2)}`;
}

function ago(iso: string | null, now: number): string {
	if (!iso) return "";
	const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
	return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.floor(s / 60)}m ago` : `${Math.floor(s / 3600)}h ago`;
}

/** Workers' time: the sum of their running times, and how many ran at once at most. */
export function workerTime(intents: IntentBrief[], now: number): { workers: number; ms: number; peak: number } {
	const spans = intents.filter((i) => i.started_at).map((i) => [Date.parse(i.started_at!), i.ended_at ? Date.parse(i.ended_at) : now] as const);
	const edges = spans.flatMap(([a, b]) => [[a, 1] as const, [b, -1] as const]).sort((x, y) => x[0] - y[0] || x[1] - y[1]);
	let at = 0;
	let peak = 0;
	for (const [, d] of edges) peak = Math.max(peak, (at += d));
	return { workers: spans.length, ms: spans.reduce((n, [a, b]) => n + Math.max(0, b - a), 0), peak };
}

function minutes(ms: number): string {
	const m = Math.round(ms / 60000);
	return m < 60 ? `${m}m` : `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

/**
 * A value that briefly shows how much it just grew ("+$0.02"), so the count can be seen moving.
 * Nothing shows on the first render or when the value goes down (a worker's final record).
 */
function useGrowth(value: number): { delta: number; key: number } {
	const last = useRef(value);
	const [shown, setShown] = useState({ delta: 0, key: 0 });
	useEffect(() => {
		const d = value - last.current;
		last.current = value;
		if (d <= 0) return;
		setShown((s) => ({ delta: d, key: s.key + 1 }));
		const t = setTimeout(() => setShown((s) => ({ ...s, delta: 0 })), 2600);
		return () => clearTimeout(t);
	}, [value]);
	return shown;
}

/** The planner and the front session, then running workers (their counts move), then the rest most expensive first. */
function order(shares: Overview["usage"]["shares"]) {
	const rank = (s: Overview["usage"]["shares"][number]) => (s.actor === "planner" ? 0 : s.actor === "front" ? 1 : s.live ? 2 : 3);
	return [...shares].sort((a, b) => rank(a) - rank(b) || b.cost - a.cost);
}

function Split({ parts, label }: { parts: Array<{ n: number; name: string; value: string; tone: "a" | "b" | "c" }>; label: string }) {
	const total = parts.reduce((n, p) => n + p.n, 0);
	return (
		<>
			{total > 0 && (
				<div class="use__split" role="img" aria-label={label}>
					{parts
						.filter((p) => p.n > 0)
						.map((p) => (
							<i key={p.name} class={`use__part--${p.tone}`} style={{ flexGrow: String(p.n) }} />
						))}
				</div>
			)}
			<div class="use__key">
				{parts.map((p) => (
					<span key={p.name}>
						<i class={`use__part--${p.tone}`} aria-hidden="true" />
						{p.name} <span class="num">{p.value}</span>
					</span>
				))}
			</div>
		</>
	);
}

/**
 * Cost, time, and tokens of the run (DESIGN.md §5.5). The planner is counted per reply and running
 * workers after each of theirs, so while the run is live the numbers move; the card says so and shows
 * each increase for a moment. Where it went, per worker, opens below. The card keeps its own clock,
 * so the times it shows move without the rest of the Overview rendering again.
 */
const UsageCard = memo(function UsageCard({ o }: { o: Overview }) {
	const u = o.usage;
	const [open, setOpen] = useState(false);
	const live = LIVE.has(o.run.status);
	const now = useTick(live);
	const counting = live && u.live > 0;
	const cost = useGrowth(u.total.cost);
	const tok = u.total.input + u.total.output + u.total.cacheRead + u.total.cacheWrite;
	const tokGrowth = useGrowth(tok);
	const work = workerTime(o.intents, now);
	const workers = u.shares.filter((s) => s.actor === "worker").length;
	const max = Math.max(...u.shares.map((s) => s.cost), 0.000001);
	const byId = new Map(o.intents.map((i) => [i.id, i]));
	const note = o.run.paused_at ? (
		<span class="use__paused paused-mark">Paused {clock(new Date(o.run.paused_at))}, time not counted</span>
	) : counting ? (
		<span class="use__live">
			<Spinner />
			Counting live
			{u.updated_at && (
				<>
					{" · last reply "}
					<span class="use__ago">
						<span class="use__ago-w" aria-hidden="true">
							00m ago
						</span>
						<span>{ago(u.updated_at, now)}</span>
					</span>
				</>
			)}
		</span>
	) : (
		`Planner and ${plural(workers, "worker")}`
	);
	return (
		<article class="card card--12 use">
			<header class="card__head">
				<h3 class="card__title">Usage</h3>
				<span class="card__note">{note}</span>
			</header>
			{!u.recorded && !u.shares.length ? (
				<p class="card__body use__empty">{o.run.ended_at ? "Not recorded: this run predates usage tracking." : "Nothing recorded yet. The planner's first reply starts the count."}</p>
			) : (
				<>
					<div class="use__figs">
						<div class="use__fig">
							<div class="use__k">Cost</div>
							<div class="use__v">
								{dollars(u.total.cost)}
								{cost.delta > 0 && (
									<span key={cost.key} class="use__grow num" aria-hidden="true">
										+{dollars(cost.delta)}
									</span>
								)}
							</div>
							<Split
								label={`Planner ${dollars(u.planner.cost)}, ${u.front?.turns ? `front session ${dollars(u.front.cost)}, ` : ""}workers ${dollars(u.workers.cost)}`}
								parts={[
									{ n: u.planner.cost, name: "Planner", value: dollars(u.planner.cost), tone: "a" },
									// The user's opencode session; runs recorded before it was counted apart have none.
									...(u.front?.turns ? [{ n: u.front.cost, name: "Front session", value: dollars(u.front.cost), tone: "c" as const }] : []),
									{ n: u.workers.cost, name: "Workers", value: dollars(u.workers.cost), tone: "b" },
								]}
							/>
						</div>
						<div class="use__fig">
							<div class="use__k">Time</div>
							<div class="use__v">{runTime(o.run, now)}</div>
							<p class="use__d">
								{work.workers ? (
									<>
										<b class="num">{work.workers}</b> {work.workers === 1 ? "worker" : "workers"} ran <b class="num">{minutes(work.ms)}</b> in total
										{work.peak > 1 && (
											<>
												, up to <b class="num">{work.peak}</b> at once
											</>
										)}
									</>
								) : (
									"No worker has started yet"
								)}
							</p>
						</div>
						<div class="use__fig">
							<div class="use__k">Tokens</div>
							<div class="use__v">
								{tokens(tok)}
								{tokGrowth.delta > 0 && (
									<span key={tokGrowth.key} class="use__grow num" aria-hidden="true">
										+{tokens(tokGrowth.delta)}
									</span>
								)}
							</div>
							<Split
								label="Tokens by kind"
								parts={[
									{ n: u.total.input, name: "In", value: tokens(u.total.input), tone: "a" },
									{ n: u.total.output, name: "Out", value: tokens(u.total.output), tone: "b" },
									{ n: u.total.cacheRead + u.total.cacheWrite, name: "Cached", value: tokens(u.total.cacheRead + u.total.cacheWrite), tone: "c" },
								]}
							/>
						</div>
					</div>
					<div class="use__more">
						<button type="button" class="req__btn" aria-expanded={open} aria-controls="usage-by" onClick={() => setOpen(!open)}>
							By worker
							<svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
								<path d="M4.5 6.5 8 10l3.5-3.5" />
							</svg>
						</button>
						{u.live > 0 && live && <span class="use__note">{plural(u.live, "running worker")} counted after each reply</span>}
					</div>
					{open && (
						<div class="use__by" id="usage-by">
							<div class="use__cols use__row--head">
								<span>{u.live && live ? "Running first, then most expensive" : "Most expensive first"}</span>
								<span />
								<span>Time</span>
								<span>Tokens</span>
								<span>Cost</span>
							</div>
							<ul class="use__rows" tabIndex={0} aria-label="Usage by planner, front session, and worker">
								{order(u.shares).map((s) => {
									const i = s.intent_id === null ? undefined : byId.get(s.intent_id);
									const session = s.actor !== "worker";
									const time = session ? runTime(o.run, now) : i?.started_at ? duration(i.started_at, i.ended_at, now) : "";
									const t = s.input + s.output + s.cacheRead + s.cacheWrite;
									return (
										<li key={s.intent_id ?? s.actor} class={`use__cols use__row${session ? " use__row--planner" : ""}${s.live ? " use__row--live" : ""}`}>
											<span class="use__who">
												{s.live && <Spinner title="Running: counted after each reply" />}
												<b>{s.actor === "planner" ? "Planner" : s.actor === "front" ? "Front session" : `Worker #${s.intent_id}`}</b>
												<span>{session ? plural(s.turns, "reply", "replies") : (s.title ?? "")}</span>
											</span>
											<span class="use__bar" aria-hidden="true">
												<i style={{ width: `${Math.max(s.cost ? 2 : 0, (s.cost / max) * 100)}%` }} />
											</span>
											<span class="num">{time}</span>
											<span class="num">{t ? tokens(t) : s.live ? "waiting" : "0"}</span>
											{/* Keyed by the value: a live row's cost lights up each time it grows. */}
											<span key={s.live ? s.cost.toFixed(4) : "c"} class={`use__cost num${s.live ? " use__cost--tick" : ""}`}>
												{dollars(s.cost)}
											</span>
										</li>
									);
								})}
							</ul>
						</div>
					)}
				</>
			)}
		</article>
	);
});

// ── needs your attention ─────────────────────────────────────────────────

/** Items the attention list and the most severe list show before they scroll. */
const ATTENTION_ROWS = 3;

/**
 * A list as tall as its first `rows` rows (rows wrap, so they are measured), which then scrolls.
 * `key` changes when the rows do.
 */
function useRowsHeight(rows: number, count: number, key: string) {
	const list = useRef<HTMLUListElement>(null);
	const [height, setHeight] = useState<number | undefined>();
	useEffect(() => {
		const el = list.current;
		if (!el || count <= rows) return setHeight(undefined);
		const measure = () => {
			const cut = el.children[rows] as HTMLElement | undefined;
			const first = el.firstElementChild as HTMLElement | null;
			if (cut && first) setHeight(cut.offsetTop - first.offsetTop);
		};
		measure();
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, [count, key]);
	return { list, height };
}

type Attention = Overview["attention"][number];

function AttentionRow({ a, onWorker }: { a: Attention; onWorker: (id: number) => void }) {
	const body = (
		<>
			<span class={`attn__mark attn__mark--${a.tone}`} aria-hidden="true" />
			<span class="attn__text">{a.text}</span>
			<span class="attn__kind">{a.kind}</span>
		</>
	);
	return a.finding ? (
		<a class="attn__row" href={href({ view: "findings", id: a.finding })} onClick={onLink}>
			{body}
		</a>
	) : a.intent ? (
		<button type="button" class="attn__row" onClick={() => onWorker(a.intent!)}>
			{body}
		</button>
	) : a.kind === "Rules" ? (
		<a class="attn__row" href={href({ view: "constraints" })} onClick={onLink}>
			{body}
		</a>
	) : (
		<div class="attn__row">{body}</div>
	);
}

/**
 * What needs the reviewer, as one line above the cards (DESIGN.md §5.5): the most serious item (an
 * unconfirmed critical or high finding before the rest, then the newest), and how many more there are.
 * The rest open below it. Nothing is shown when nothing needs a look.
 */
const AttentionBanner = memo(function AttentionBanner({ o, onWorker }: { o: Overview; onWorker: (id: number) => void }) {
	const [open, setOpen] = useState(false);
	const lead = o.attention.find((a) => a.tone === "red") ?? o.attention[0];
	if (!lead) return null;
	const rest = o.attention.filter((a) => a !== lead);
	return (
		<section class="card card--12 attnb" aria-label="Needs your attention">
			<div class="attnb__lead">
				<AttentionRow a={lead} onWorker={onWorker} />
				{rest.length > 0 && (
					<button type="button" class="req__btn attnb__more" aria-expanded={open} aria-controls="attention-rest" onClick={() => setOpen(!open)}>
						<span class="num">{rest.length}</span> more
						<svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
							<path d="M4.5 6.5 8 10l3.5-3.5" />
						</svg>
					</button>
				)}
			</div>
			{open && rest.length > 0 && (
				<ul class="attn attnb__rest" id="attention-rest" tabIndex={0} aria-label={`${rest.length} more, newest first`}>
					{rest.map((a, i) => (
						<li key={i}>
							<AttentionRow a={a} onWorker={onWorker} />
						</li>
					))}
				</ul>
			)}
		</section>
	);
});

// ── weakness types: where the findings of each severity fall, by family and type ──

const SEVERITY_NODES: SankeyNode[] = SEVERITIES.map((s) => ({ key: s, name: SEVERITY_NAME[s], ink: `sevink--${s}`, href: findingsHref({ sev: s }) }));

/** Below this width the diagram leaves out the types: three columns would leave no room for ribbons. */
const TYPES_FROM = 540;

/**
 * Severity, then family of weakness, then type (DESIGN.md §5.5): which kinds the serious findings fall
 * under. A type opens the Findings view searched for it; its CWEs are in its title.
 */
const WeaknessCard = memo(function WeaknessCard({ o }: { o: Overview }) {
	const box = useRef<HTMLDivElement>(null);
	const [wide, setWide] = useState(true);
	useLayoutEffect(() => {
		const el = box.current;
		if (!el) return;
		const measure = () => setWide(el.clientWidth >= TYPES_FROM);
		measure();
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, []);
	const family = (g: Overview["weakness"][number]): FindingFamily => ((FINDING_FAMILIES as readonly string[]).includes(g.family) ? (g.family as FindingFamily) : "other");
	const families: SankeyNode[] = FINDING_FAMILIES.map((f) => ({
		key: f,
		name: categoryName(f),
		title: o.weakness
			.filter((g) => family(g) === f)
			.map((g) => `${categoryName(g.category)} ${g.count}`)
			.join(", "),
	}));
	const types: SankeyNode[] = o.weakness.map((g) => ({
		key: g.category,
		name: categoryName(g.category),
		href: findingsHref({ q: g.category }),
		title: g.cwes.map((c) => `${c.cwe ?? "no CWE"}${c.name && c.cwe ? ` ${c.name}` : ""}: ${c.severities.length}`).join("\n"),
	}));
	const paths: SankeyPath[] = o.weakness.flatMap((g) =>
		SEVERITIES.map((s) => ({ keys: [s, family(g), g.category], n: g.cwes.reduce((n, c) => n + c.severities.filter((x) => x === s).length, 0) })),
	);
	const used = new Set(o.weakness.map(family)).size;
	return (
		<Card
			title="Weakness types"
			note={o.weakness.length ? `${plural(used, "family", "families")} · ${plural(o.weakness.length, "type")}` : undefined}
			span={12}
		>
			<div class="card__body">
				<div ref={box}>
					<Sankey
						scope={o.run.id}
						columns={wide ? [SEVERITY_NODES, families, types] : [SEVERITY_NODES, families]}
						paths={wide ? paths : paths.map((p) => ({ keys: p.keys.slice(0, 2), n: p.n }))}
						label={`Findings by severity, by family of weakness${wide ? ", and by type" : ""}`}
					/>
				</div>
				{!o.weakness.length && <p class="card__empty--plain">No findings yet.</p>}
			</div>
		</Card>
	);
});

// ── goals ────────────────────────────────────────────────────────────────

const GoalsCard = memo(function GoalsCard({ o }: { o: Overview }) {
	const met = o.goals.filter((g) => g.state === "met").length;
	return (
		<Card title="Goals" note={`${met} of ${o.goals.length} met`} span={12}>
			<div class="card__body goals">
				<div class="goals__seg" aria-hidden="true">
					{o.goals.map((g, i) => (
						<i key={g.id} class={`goals__part goals__part--${g.state}`} style={{ "--i": String(i) }} />
					))}
				</div>
				<ul class="goals__list">
					{o.goals.map((g) => (
						<li key={g.id} class={`goal goal--${g.state}`}>
							<span class="goal__mark" aria-hidden="true" />
							<span class="goal__text">{g.title.replace(/^G\d+:\s*/, "")}</span>
						</li>
					))}
				</ul>
			</div>
		</Card>
	);
});

// ── work: one bar per intent on the run's time, its findings at the end ──

/**
 * The timeline runs on working time: pauses and the time before a continuation are left out
 * (docs/DESIGN.md §31, §32), so a run continued days later does not squeeze its bars into a point.
 * `at` turns a clock time into working milliseconds since the run started.
 */
function span(o: Overview, now: number): { from: number; to: number; at: (t: number) => number } {
	const start = Date.parse(o.run.created_at);
	const gaps = (o.run.gaps ?? []).map(([a, b]) => [Date.parse(a), Date.parse(b)] as const);
	const at = (t: number) => gaps.reduce((w, [a, b]) => (t > a ? w - (Math.min(t, b) - a) : w), t - start);
	const end = o.run.ended_at ?? o.run.paused_at;
	return { from: 0, to: Math.max(60_000, at(end ? Date.parse(end) : now)), at };
}

function ticks(from: number, to: number): Array<{ at: number; label: string }> {
	const minutes = (to - from) / 60_000;
	const step = [1, 2, 5, 10, 15, 30, 60, 120, 240, 480, 1440].find((s) => minutes / s <= 6) ?? 1440;
	const out = [];
	for (let m = 0; m <= minutes; m += step) out.push({ at: from + m * 60_000, label: m >= 60 ? `${Math.floor(m / 60)}h${m % 60 ? ` ${m % 60}m` : ""}` : `${m}m` });
	return out;
}

/** Rows the timeline shows before it scrolls. */
const TIMELINE_ROWS = 10;

function barClass(i: IntentBrief): string {
	if (i.state === "running") return i.attention ? "tl__bar--stuck" : "tl__bar--running";
	if (i.state === "failed") return "tl__bar--failed";
	if (i.state === "blocked" || i.state === "exhausted") return "tl__bar--blocked";
	if (i.state === "paused") return "tl__bar--paused";
	return "tl__bar--ended";
}

/** How far the hover card sits from the pointer, and from the edges of the window. */
const TIP_GAP = 12;

type Point = { x: number; y: number };

/**
 * What a row of the timeline is, at a readable size: the card follows the pointer, to its lower right,
 * and turns to the other side at the edges of the window. It is put in the body, so no card clips it.
 * The pointer's position is read from `point` and the card is moved in place (`place`), so following
 * the pointer renders nothing again.
 */
function IntentTip({ i, now, point, place }: { i: IntentBrief; now: number; point: { current: Point }; place: { current: (() => void) | undefined } }) {
	const el = useRef<HTMLDivElement>(null);
	const position = () => {
		const tip = el.current;
		if (!tip) return;
		const { x: px, y: py } = point.current;
		const { offsetWidth: w, offsetHeight: h } = tip;
		const right = px + TIP_GAP + w <= innerWidth - TIP_GAP;
		const below = py + TIP_GAP + h <= innerHeight - TIP_GAP;
		const x = right ? px + TIP_GAP : Math.max(TIP_GAP, px - TIP_GAP - w);
		const y = below ? py + TIP_GAP : Math.max(TIP_GAP, py - TIP_GAP - h);
		tip.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
	};
	place.current = position;
	useLayoutEffect(position);
	useEffect(
		() => () => {
			place.current = undefined;
		},
		[],
	);
	const method = i.method ? (METHOD_NAME[i.method] ?? i.method.replace(/_/g, " ")) : null;
	return createPortal(
		<div class="tip" ref={el} role="tooltip" id="tl-tip">
			<p class="tip__title">
				<span class="tip__id num">#{i.id}</span>
				{i.title}
			</p>
			<p class="tip__meta">
				<StatusTag kind="intent" status={i.state} label={i.attention && i.state === "running" ? "running, needs a look" : i.state} />
				{i.started_at && <span class="num">{duration(i.started_at, i.ended_at, now)}</span>}
				{method && <span>{method}</span>}
			</p>
			{i.findings && (
				<p class="tip__meta">
					<span class={`sq sevfill--${i.findings.worst}`} aria-hidden="true" />
					<span>
						<b class="num">{i.findings.count}</b> {i.findings.count === 1 ? "finding" : "findings"}, worst {SEVERITY_NAME[i.findings.worst]}
					</span>
				</p>
			)}
			{i.summary && <p class="tip__summary">{i.summary}</p>}
		</div>,
		document.body,
	);
}

/** What a timeline row does with the pointer and the keyboard; one object for every row, made once. */
interface RowActions {
	pick: (id: number) => void;
	enter: (id: number) => void;
	move: (id: number, p: Point) => void;
	focus: (id: number, p: Point) => void;
	blur: () => void;
}

/** One row of the timeline. Rendered again only when what it shows changes. */
const TimelineRow = memo(function TimelineRow(props: { i: IntentBrief; n: number; left: string; right: string; on: boolean; linked: boolean; described: boolean; act: RowActions }) {
	const { i, n, left, right, on, linked, described, act } = props;
	return (
		<button
			type="button"
			role="listitem"
			class={`tl${on ? " tl--on" : ""}${linked ? " tl--linked" : ""}`}
			onClick={() => act.pick(i.id)}
			onMouseEnter={() => act.enter(i.id)}
			onMouseMove={(e) => act.move(i.id, { x: e.clientX, y: e.clientY })}
			onFocus={(e) => {
				// From the keyboard there is no pointer: the card goes under the row's label.
				if (!e.currentTarget.matches(":focus-visible")) return;
				const r = e.currentTarget.getBoundingClientRect();
				act.focus(i.id, { x: r.left, y: r.bottom - TIP_GAP / 2 });
			}}
			onBlur={act.blur}
			aria-describedby={described ? "tl-tip" : undefined}
			aria-label={`#${i.id} ${i.title}: ${i.state}. Show its activity.`}
		>
			<span class="tl__label">
				<span class="tl__id num">#{i.id}</span>
				{i.title}
			</span>
			<span class="tl__track">
				<span class={`tl__bar ${barClass(i)}`} style={{ left, width: `max(4px, calc(${right} - ${left}))`, "--i": String(n) }}>
					{i.state === "running" && <Spinner class="tl__spin" />}
				</span>
			</span>
			<span class="tl__result">
				{i.findings && (
					<>
						<span class={`sq sevfill--${i.findings.worst}`} aria-hidden="true" />
						<span class="num" aria-label={`${plural(i.findings.count, "finding")}, worst ${i.findings.worst}`}>
							{i.findings.count}
						</span>
					</>
				)}
			</span>
		</button>
	);
});

/** Ticks of the timeline: about one pixel of a running bar's growth on a wide card, at least a second apart. */
const tickMs = (spanMs: number) => Math.min(10_000, Math.max(1000, Math.round(spanMs / 800)));

const WorkCard = memo(function WorkCard(props: { o: Overview; channel: Channel; onPick: (id: number) => void; hover: Hover }) {
	const { o, channel, onPick, hover } = props;
	const live = LIVE.has(o.run.status);
	// The card keeps its own clock; on a long run the bars move less than a pixel a second, so it ticks less often.
	const now = useTick(live, tickMs(span(o, Date.now()).to));
	const { from, to, at } = span(o, now);
	const pct = (t: number) => `${Math.min(100, Math.max(0, ((t - from) / (to - from)) * 100)).toFixed(2)}%`;
	const rows = useMemo(() => o.intents.filter((i) => i.started_at).sort((a, b) => Date.parse(a.started_at!) - Date.parse(b.started_at!)), [o.intents]);
	const done = o.intents.filter((i) => !["open", "queued", "running", "paused"].includes(i.state)).length;
	const linked = useStore(hover.linked);
	// A long run keeps a fixed height and scrolls; it opens at the latest intents, where the live ones are.
	const list = useRef<HTMLDivElement>(null);
	const opened = useRef(false);
	useEffect(() => {
		const el = list.current;
		if (!el || opened.current || !rows.length) return;
		opened.current = true;
		el.scrollTop = el.scrollHeight;
	}, [rows.length]);
	// The row under the pointer (or the one the keyboard is on); where its card goes is kept apart.
	const [tip, setTip] = useState<number>();
	const tipRef = useRef<number>();
	tipRef.current = tip;
	const point = useRef<Point>({ x: 0, y: 0 });
	const place = useRef<() => void>();
	const pickRef = useRef(onPick);
	pickRef.current = onPick;
	const act = useMemo<RowActions>(
		() => ({
			pick: (id) => pickRef.current(id),
			enter: (id) => hover.ping.set(id),
			move: (id, p) => {
				point.current = p;
				if (tipRef.current !== id) setTip(id);
				else place.current?.();
			},
			focus: (id, p) => {
				point.current = p;
				setTip(id);
				place.current?.();
			},
			blur: () => setTip(undefined),
		}),
		[hover],
	);
	const tipped = tip !== undefined ? rows.find((i) => i.id === tip) : undefined;
	const note = `${plural(o.intents.length, "intent")} · ${done} done${o.activity.recorded ? ` · ${plural(o.activity.commands, "command")}` : ""}`;
	const nowAt = Math.min(at(now), to);
	return (
		<Card title="Work" note={note} span={12}>
			<div class="card__body">
				{!rows.length ? (
					<p class="card__empty--plain">No intent has started yet.</p>
				) : (
					<div
						class="timeline"
						onMouseLeave={() => {
							hover.ping.set(undefined);
							setTip(undefined);
						}}
					>
						<div class={`timeline__rows${rows.length > TIMELINE_ROWS ? " timeline__rows--scroll" : ""}`} role="list" ref={list} tabIndex={rows.length > TIMELINE_ROWS ? 0 : undefined} aria-label="Intents over time">
							{rows.map((i, n) => (
								<TimelineRow
									key={i.id}
									i={i}
									n={n}
									left={pct(at(Date.parse(i.started_at!)))}
									right={pct(i.ended_at ? at(Date.parse(i.ended_at)) : nowAt)}
									on={channel === i.id}
									linked={linked.includes(i.id)}
									described={tip === i.id}
									act={act}
								/>
							))}
						</div>
						<div class="tl tl--axis" aria-hidden="true">
							<span />
							<span class="tl__track">
								{ticks(from, to).map((t) => (
									<span key={t.at} class="tl__tick" style={{ left: pct(t.at) }}>
										{t.label}
									</span>
								))}
							</span>
							<span />
						</div>
					</div>
				)}
				{tipped && <IntentTip i={tipped} now={now} point={point} place={place} />}
				{o.intents.length > rows.length && <p class="small muted">{plural(o.intents.length - rows.length, "intent")} not started yet.</p>}
			</div>
		</Card>
	);
});

// ── the view ─────────────────────────────────────────────────────────────

/** The statement, the run's state, and the request. The time in a finished run's statement does not move. */
const OverviewHead = memo(function OverviewHead({ o }: { o: Overview }) {
	return (
		<div class="ovhead">
			<Statement parts={statement(o, Date.now())} />
			<RunLine o={o} />
			<Request text={o.run.request} />
			{o.run.continuations?.map((c, n) => (
				<Request
					key={c.at}
					id={`run-continued-${n}`}
					label="Continued"
					text={c.message || "Continued without a message"}
					note={`${localTime(c.at)} · was ${c.previous_status}${c.confirmed ? (c.goal_ids.length ? ` · ${plural(c.goal_ids.length, "goal")} added` : "") : " · waiting for your approval"}`}
				/>
			))}
		</div>
	);
});

const NO_INTENTS: IntentBrief[] = [];

/**
 * The Overview. It renders again only when its data or its own choices change: every card is memo'd and
 * keeps its own clock, the answer's unchanged parts keep their identity (client.ts share), and what the
 * pointer is over goes through `hover`, which only the timeline and the components read.
 */
export function OverviewView({ runId }: { runId: number }) {
	const res = useResource<Overview>(`/api/runs/${runId}/overview`);
	const [channel, setChannel] = useState<Channel>("all");
	const [tab, setTab] = useState<"summary" | "activity">("summary");
	const hover = useMemo<Hover>(() => ({ ping: new Store<number | undefined>(undefined), linked: new Store<readonly number[]>(NO_IDS) }), []);
	const o = res.data;
	const live = !!o && LIVE.has(o.run.status);
	useEffect(() => setChannel("all"), [runId]);
	const pick = useCallback((c: Channel) => {
		setChannel(c);
		setTab("activity");
	}, []);
	return (
		<div class={`overview overview--${tab}`}>
			<div class="overview__tabs" role="tablist" aria-label="Overview">
				<button type="button" role="tab" class="chip" aria-selected={tab === "summary"} aria-pressed={tab === "summary"} onClick={() => setTab("summary")}>
					Summary
				</button>
				<button type="button" role="tab" class="chip" aria-selected={tab === "activity"} aria-pressed={tab === "activity"} onClick={() => setTab("activity")}>
					Activity
				</button>
			</div>
			<div class="overview__summary">
				{res.error && !o && <Callout tone="error">The run could not be read: {res.error.message}.</Callout>}
				{o && (
					<>
						<OverviewHead o={o} />
						<div class="dash">
							<AttentionBanner o={o} onWorker={pick} />
							<FindingsCard o={o} />
							<UsageCard o={o} />
							<WeaknessCard o={o} />
							<GoalsCard o={o} />
							<ComponentTree o={o} hover={hover} onWorker={pick} />
							<WorkCard o={o} channel={channel} onPick={pick} hover={hover} />
						</div>
					</>
				)}
			</div>
			<ActivityPane runId={runId} live={live} intents={o?.intents ?? NO_INTENTS} channel={channel} onChannel={setChannel} />
		</div>
	);
}
