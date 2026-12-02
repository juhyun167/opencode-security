// The frame of every view (docs/web-ui/DESIGN.md §5.1): navigation, top bar, connection state.
import type { ComponentChildren } from "preact";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { connection, endReason, lastLive, reconnect, slow, useStore } from "./client.ts";
import { Callout, Icon, Logo, StatusTag, useTick } from "./components.tsx";
import { Dropdown } from "./dropdown.tsx";
import { clock, duration, RUN_STATUS, runTime } from "./format.ts";
import { href, NAV, navigate, onLink, type Route, VIEWS } from "./router.ts";
import type { Meta, RunStatus, RunSummary } from "./types.ts";

function counts(status: RunStatus | undefined): Partial<Record<string, number>> {
	if (!status) return {};
	return { intents: status.counts.running, findings: status.counts.critical_high, constraints: status.enforcement.refused };
}

function Enforcement({ status }: { status: RunStatus | undefined }) {
	if (!status) return null;
	const e = status.enforcement;
	const off = e.sandbox === "disabled";
	return (
		<div class={`nav__foot${off ? " nav__foot--off" : ""}`} aria-label="Enforcement">
			<span class="enforcement">
				<strong>{off ? "Sandbox not enforced" : e.sandbox === "enforced" ? "Sandbox enforced" : "Sandbox not started"}</strong>
			</span>
			<span>
				{e.policy_version ? `Policy v${e.policy_version}${e.http_inspection ? ", HTTP inspected" : ""}` : "No approved policy: every connection refused"}
			</span>
			{e.refused > 0 && <span>{e.refused} refused</span>}
		</div>
	);
}

/** A model as the navigation shows it: its id; the provider is in the title. */
function modelName(model: string): string {
	return model.slice(model.indexOf("/") + 1);
}

/**
 * The models the run's replies come from (DESIGN.md §5.1): the planner's, and the workers' (those
 * running now, or the last to run). A row is left out until its first reply is recorded.
 */
function Models({ status }: { status: RunStatus | undefined }) {
	const m = status?.models;
	if (!m || (!m.planner && !m.workers.length)) return null;
	const rows: Array<[string, string[]]> = [];
	if (m.planner) rows.push(["Planner", [m.planner]]);
	if (m.workers.length) rows.push([m.workers.length > 1 ? "Workers" : "Worker", m.workers]);
	return (
		<dl class="nav__models" aria-label="Models">
			{rows.map(([who, models]) => (
				<div key={who} class="nav__model">
					<dt>{who}</dt>
					{models.map((model) => (
						<dd key={model} title={model}>
							{modelName(model)}
						</dd>
					))}
				</div>
			))}
		</dl>
	);
}

function ConnectionIndicator() {
	const state = useStore(connection);
	const label = { connecting: "Connecting", live: "Live", reconnecting: "Reconnecting", disconnected: "Disconnected", ended: "opencode has quit" }[state];
	return (
		<span class={`conn conn--${state === "ended" ? "disconnected" : state}`} role="status" aria-live="polite">
			<span class="conn__dot" aria-hidden="true" />
			{label}
		</span>
	);
}

/** Lost connection notices (DESIGN.md §7). */
/** Why the web UI stopped, without repeating "stopped" (the reason may be only that word). */
function stopWords(reason: string | undefined): string {
	if (!reason || /quit/.test(reason)) return "opencode is no longer running in this directory.";
	const why = reason.replace(/^(opencode-security )?stopped( the web UI)?\s*/i, "").trim();
	return why ? `The web UI was stopped ${/^(with|by)\b/.test(why) ? why : `(${why})`}.` : "The web UI was stopped.";
}

/** Lost connection notice (DESIGN.md §7), or nothing. */
function ConnectionNotice() {
	const state = useStore(connection);
	const since = useStore(lastLive);
	const reason = useStore(endReason);
	const [long, setLong] = useState(false);
	useEffect(() => {
		if (state !== "reconnecting") return setLong(false);
		const t = setTimeout(() => setLong(true), 10_000);
		return () => clearTimeout(t);
	}, [state]);
	if (state === "ended" || state === "disconnected")
		return (
			<Callout
				tone="error"
				action={
					<button type="button" class="btn btn--secondary btn--small" onClick={reconnect}>
						Try again
					</button>
				}
			>
				{state === "ended" ? stopWords(reason) : "opencode is no longer running in this directory."} Records are from {since ? clock(since) : "then"}; run{" "}
				<code>ocsec web</code> in this directory, or <code>/security-review web</code> in opencode.
			</Callout>
		);
	if (state === "reconnecting" && long)
		return <Callout tone="warning">Connection to opencode was lost{since ? ` at ${clock(since)}` : ""}. This is the data from then; the page keeps trying to reconnect.</Callout>;
	return null;
}

type Waiting = RunStatus["waiting"][number];

const WAIT_WORDS: Record<string, string> = {
	ask_user_question: "is asking you a question",
	request_policy_approval: "asks you to approve rules",
	request_user_login: "needs you to log in",
};

/** Who waits and for what kind of answer. What is asked (the question, the rules, the login) is read in opencode, where it is answered. */
function waitText(w: Waiting): string {
	const who = w.actor === "worker" && w.intent_id ? `Worker #${w.intent_id}` : "The planner";
	return `${who} ${WAIT_WORDS[w.tool] ?? "is waiting for you"}.`;
}

const canNotify = () => typeof Notification === "function";

/**
 * The run waits for the user (a question, rules to approve, a login): a notice in the strip, the tab's
 * title, and a desktop notification when the user turned them on (DESIGN.md §7). Calls already open
 * when the page loads only get the notice; new ones also get the notification.
 */
function useWaitingAlerts(waiting: Waiting[]): void {
	const seen = useRef<Set<number> | undefined>(undefined);
	useEffect(() => {
		const ids = new Set(waiting.map((w) => w.id));
		if (seen.current && canNotify() && Notification.permission === "granted")
			for (const w of waiting)
				if (!seen.current.has(w.id)) {
					const n = new Notification("opencode-security is waiting for you", { body: `${waitText(w)} Answer in opencode to continue the run.`, tag: `ocsec-wait-${w.id}` });
					n.onclick = () => {
						window.focus();
						n.close();
					};
				}
		seen.current = ids;
		document.title = waiting.length ? `(${waiting.length}) Waiting for you · OpenCode Security` : "OpenCode Security";
	}, [waiting.map((w) => w.id).join(",")]);
}

function WaitingNotice({ waiting, now }: { waiting: Waiting[]; now: number }) {
	const [permission, setPermission] = useState(canNotify() ? Notification.permission : "denied");
	if (!waiting.length) return null;
	const w = waiting[0]!;
	const ask =
		permission === "default" ? (
			<button type="button" class="btn btn--secondary btn--small" onClick={() => void Notification.requestPermission().then(setPermission)}>
				Notify me next time
			</button>
		) : undefined;
	return (
		<Callout tone="warning" action={ask}>
			<strong class="callout__lead">{waitText(w)}</strong>The run continues after you answer in opencode
			{waiting.length > 1 ? `; ${waiting.length - 1} more ${waiting.length === 2 ? "call is" : "calls are"} waiting` : ""}. Waiting for {duration(w.at, null, now)}.
		</Callout>
	);
}

/**
 * The run was paused because the model API failed (docs/DESIGN.md §35): who it failed for, what the
 * provider said, and how to go on. A pause by the user needs no notice; the run's state says it.
 */
function FailureNotice({ status }: { status: RunStatus | undefined }) {
	const pause = status?.pause;
	if (!pause?.failure || !status?.run.paused_at) return null;
	// "the model API failed for the planner: 429 …": the sentence, then what the provider said.
	const cut = pause.reason.indexOf(": ");
	const what = cut < 0 ? pause.reason : pause.reason.slice(0, cut);
	const said = cut < 0 ? "" : pause.reason.slice(cut + 2);
	return (
		<Callout tone="error">
			<strong class="callout__lead">The run is paused: {what}.</strong>
			{said && <span class="callout__said">{said}</span>}
			Enter <code>/security-review resume</code> in opencode (or run <code>ocsec resume</code>) to continue when the cause is gone. Paused at {clock(new Date(pause.at))}.
		</Callout>
	);
}

/**
 * Notices in a strip under the top bar, across the whole width, that stays while the page scrolls. Its
 * height is published as --banner-h so panes fixed to the window's right side start below it.
 */
function Notices({ status, now }: { status: RunStatus | undefined; now: number }) {
	const conn = useStore(connection);
	const strip = useRef<HTMLDivElement>(null);
	// After opencode quit, an open call is no longer waiting for anyone.
	const waiting = conn === "ended" || conn === "disconnected" ? [] : (status?.waiting ?? []);
	useWaitingAlerts(waiting);
	const wait = <WaitingNotice waiting={waiting} now={now} />;
	const lost = <ConnectionNotice />;
	useLayoutEffect(() => {
		const root = document.documentElement.style;
		const el = strip.current;
		const set = () => root.setProperty("--banner-h", el && el.childElementCount ? `${el.offsetHeight}px` : "0px");
		set();
		if (!el || typeof ResizeObserver !== "function") return;
		const ro = new ResizeObserver(set);
		ro.observe(el);
		return () => ro.disconnect();
	});
	return (
		<div class="banner" ref={strip} aria-live="polite">
			<FailureNotice status={status} />
			{wait}
			{lost}
		</div>
	);
}

export function Shell(props: { route: Route; meta: Meta | undefined; runs: RunSummary[]; runId: number | undefined; status: RunStatus | undefined; children: ComponentChildren }) {
	const { route, meta, runs, runId, status } = props;
	const [menu, setMenu] = useState(false);
	const busy = useStore(slow);
	const conn = useStore(connection);
	const run = status?.run;
	const ticking = !!run && !run.ended_at && !run.paused_at && conn === "live";
	const now = useTick(ticking);
	const perRun = VIEWS.find((v) => v.slug === route.view)!.perRun;
	const n = counts(status);
	useEffect(() => setMenu(false), [route.view]);
	return (
		<div class="shell">
			<nav class={`nav${menu ? " nav--open" : ""}`} aria-label="Views">
				<a class="nav__logo" href={href({ view: "overview" })} onClick={onLink}>
					<Logo />
				</a>
				<ul class="nav__list">
					{NAV.map((v, i) => (
						<li key={v.slug}>
							<a class="nav-item" href={href({ view: v.slug })} onClick={onLink} aria-current={route.view === v.slug ? "page" : undefined} aria-keyshortcuts={String(i + 1)}>
								<span class="nav-item__key">{i + 1}</span>
								<span>{v.name}</span>
								{n[v.slug] ? (
									<span class="nav-item__count" title={v.slug === "findings" ? "Critical and high findings" : v.slug === "constraints" ? "Refused requests" : "Running workers"}>
										{n[v.slug]}
									</span>
								) : null}
							</a>
						</li>
					))}
				</ul>
				<div class="nav__bottom">
					<Models status={status} />
					<Enforcement status={status} />
				</div>
			</nav>
			<div class="main">
				<header class="topbar">
					<button type="button" class="btn btn--tertiary btn--icon topbar__menu" aria-label="Views" aria-expanded={menu} onClick={() => setMenu(!menu)}>
						<Icon name="menu" />
					</button>
					<span class="topbar__brand" aria-hidden="true">
						<Logo markOnly />
					</span>
					<span class="topbar__cwd" title={meta?.cwd}>
						{meta?.cwd ?? ""}
					</span>
					{runs.length > 0 && (
						<div class={`topbar__run${perRun ? "" : " topbar__run--quiet"}`}>
							<Dropdown
								label="Run"
								size="small"
								align="end"
								value={String(runId ?? "")}
								display={run ? `Run ${run.id}, ${RUN_STATUS[run.status] ?? run.status}` : undefined}
								choices={runs.map((r) => ({
									value: String(r.id),
									label: `Run ${r.id}`,
									aside: <StatusTag kind="run" status={r.status} label={RUN_STATUS[r.status] ?? r.status} />,
									detail: r.request,
								}))}
								onChange={(v) => navigate(href({ view: route.view, run: Number(v) }, undefined))}
							/>
							{run && <span class="topbar__elapsed small num">{runTime(run, now)}</span>}
						</div>
					)}
					<span class={runs.length ? undefined : "topbar__push"}>
						<ConnectionIndicator />
					</span>
					{busy && <span class="progress" aria-hidden="true" />}
				</header>
				<Notices status={status} now={now} />
				<main class="view" id="view">
					{props.children}
				</main>
			</div>
		</div>
	);
}
