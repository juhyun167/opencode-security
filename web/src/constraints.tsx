// The Constraints view (docs/web-ui/DESIGN.md §5.6): what is enforced, the rules in the order they
// decide, and every request they refused. Lists, not figures: the reviewer reads what a rule allows
// and why a request stopped. A refusal opens on the right with the commands that ran into it.
import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import { useResource } from "./client.ts";
import { Callout, CodeBlock, Highlight, Icon, Statement, type StatementPart, useDelayed } from "./components.tsx";
import { clock, localTime, plural } from "./format.ts";
import { OUTPUT } from "./highlight.ts";
import { href, navigate, onLink } from "./router.ts";
import type { ConstraintRule, Constraints, Refusal, RefusalDetail } from "./types.ts";

const time = (iso: string) => clock(new Date(iso));
const span = (a: string, b: string) => (time(a) === time(b) ? time(a) : `${time(a)} to ${time(b)}`);
const M = ({ children }: { children: ComponentChildren }) => <span class="mono">{children}</span>;

/** A rule as a sentence; the values stay in the code face. */
/** A rule in words, with what it names in the code face. The question window draws drafted rules with it too. */
export function RuleText({ r }: { r: Pick<ConstraintRule, "effect" | "action" | "host" | "cidr" | "ports" | "methods" | "paths"> }) {
	if (r.action === "browser.use") return <>{r.effect === "allow" ? "Workers may use a headless browser" : "Workers may not use a headless browser"}</>;
	if (r.action === "ghidra.use") return <>{r.effect === "allow" ? "Workers may analyze binaries with Ghidra (the server runs outside the sandbox)" : "Workers may not use Ghidra"}</>;
	const where = r.host === "*" ? "any host" : (r.host ?? r.cidr ?? "");
	if (r.action === "net.connect")
		return (
			<>
				Connect to {r.host === "*" ? "any host" : <M>{where}</M>} {r.ports ? <>on port {<M>{r.ports}</M>}</> : "on any port"}
			</>
		);
	return (
		<>
			{r.methods ? <M>{r.methods.join(" ")}</M> : "Any"} requests to <M>{`${where}${r.ports ? `:${r.ports}` : ""}`}</M>
			{r.paths ? (
				<>
					{" "}
					on <M>{r.paths.join(" ")}</M>
				</>
			) : (
				", any path"
			)}
		</>
	);
}

function who(b: Refusal): string {
	return b.actor === "planner" ? "Planner" : b.intent ? `Worker #${b.intent.id} · ${b.intent.title}` : "A worker";
}
function why(b: Refusal): ComponentChildren {
	if (b.action === "sandbox") return "The sandbox could not start";
	if (b.rule_id)
		return (
			<>
				Denied by <b>{b.rule_id}</b>
			</>
		);
	return "No rule allows it";
}
const actorKey = (b: Refusal) => (b.actor === "planner" ? "planner" : `w${b.intent?.id ?? 0}`);

/** The view's statement: whether the rules hold, and how much they refused. Who was refused most is in the list. */
function statement(c: Constraints): StatementPart[] {
	if (c.enforcement.sandbox === "disabled") return [{ hl: "The sandbox is off,", tone: "bad" }, "commands run without the rules"];
	if (!c.policy) return ["No rules approved yet,", "every connection is refused"];
	const total = c.refused.reduce((n, b) => n + b.count, 0);
	const head = `Policy v${c.policy.version} is enforced,`;
	return total ? [head, { hl: `${plural(total, "request")} refused`, tone: "bad" }] : [head, "nothing refused"];
}

// ── what is enforced ─────────────────────────────────────────────────────

function State({ c }: { c: Constraints }) {
	const e = c.enforcement;
	const p = c.policy;
	const on = p ? p.rules.filter((r) => !r.disabled).length : 0;
	const items: Array<{ tone: "good" | "bad" | "quiet"; title: string; text: string }> = [
		e.sandbox === "enforced"
			? { tone: "good", title: "Sandbox enforced", text: "Every bash command of the planner and the workers runs inside it." }
			: e.sandbox === "disabled"
				? { tone: "bad", title: "Sandbox not enforced", text: e.reason ?? "Commands run without the sandbox." }
				: { tone: "quiet", title: "Sandbox not started", text: "It starts with the first command after the scope is approved." },
		p
			? { tone: "good", title: "Network rules in force", text: `Policy v${p.version}, approved ${localTime(p.approved_at)}. ${on} on${p.rules.length - on ? `, ${p.rules.length - on} off` : ""}.` }
			: { tone: "bad", title: "No approved policy", text: "Every connection is refused until you approve one." },
		p?.inspection
			? { tone: "good", title: "HTTP inspection on", text: "The method and path of each request are checked." }
			: { tone: "quiet", title: "HTTP inspection off", text: "Only hosts and ports are checked." },
	];
	return (
		<ul class="kstate" aria-label="Enforcement">
			{items.map((i) => (
				<li key={i.title} class={`kstate--${i.tone}`}>
					<i aria-hidden="true" />
					<strong>{i.title}</strong>
					<small>{i.text}</small>
				</li>
			))}
		</ul>
	);
}

// ── rules, in the order they decide ──────────────────────────────────────

function RulesCard({ c, hl, onHover }: { c: Constraints; hl: string | undefined; onHover: (k: string | undefined) => void }) {
	const p = c.policy!;
	const deny = p.rules.filter((r) => r.effect === "deny");
	const allow = p.rules.filter((r) => r.effect === "allow");
	const off = p.rules.filter((r) => r.disabled).length;
	const row = (r: ConstraintRule) => (
		<li key={r.id} class={`krule${r.disabled ? " krule--off" : ""}${hl === r.id ? " krule--hl" : ""}`} onMouseEnter={() => onHover(r.id)} onMouseLeave={() => onHover(undefined)}>
			<span class={`keffect keffect--${r.effect}`}>{r.effect === "allow" ? "Allow" : "Deny"}</span>
			<span class="ktext">
				<RuleText r={r} />
				{r.disabled && <span class="koff">Off</span>}
				{r.added && <span class="pill knew">Added in v{p.version}</span>}
			</span>
			<span class={`khits num${r.refused ? " khits--some" : ""}`}>{r.disabled ? "not in force" : r.refused ? `${r.refused} refused` : ""}</span>
			<span class="kmeta">
				<span class="pixel">
					{r.id} · {r.action}
				</span>
				{r.note && <> · {r.note}</>}
			</span>
		</li>
	);
	return (
		<article class="card card--7 kcard">
			<header class="card__head">
				<h3 class="card__title">Rules</h3>
				<span class="card__note">
					Policy v{p.version} · {plural(p.rules.length, "rule")}
					{off ? `, ${off} off` : ""}
				</span>
			</header>
			<p class="kexplain">
				Enforced on every connection of the planner and the workers. <b>A matching deny rule wins</b>, then a matching allow rule. <b>Anything else is refused.</b>
			</p>
			{deny.length > 0 && (
				<>
					<h4 class="kgroup">
						Deny · {plural(deny.length, "rule")}
						<span>Refused</span>
					</h4>
					<ul class="krules">{deny.map(row)}</ul>
				</>
			)}
			<h4 class="kgroup">
				Allow · {plural(allow.length, "rule")}
				{!deny.length && <span>Refused</span>}
			</h4>
			<ul class="krules">{allow.length ? allow.map(row) : <li class="krule krule--none">No allow rules: nothing can be reached.</li>}</ul>
			<h4 class="kgroup">Everything else</h4>
			<ul class="krules">
				<li class={`krule${hl === "default" ? " krule--hl" : ""}`} onMouseEnter={() => onHover("default")} onMouseLeave={() => onHover(undefined)}>
					<span class="keffect keffect--deny">Deny</span>
					<span class="ktext">Anything no rule above allows</span>
					<span class={`khits num${c.default_refused ? " khits--some" : ""}`}>{c.default_refused ? `${c.default_refused} refused` : ""}</span>
					<span class="kmeta">Always on. An allow rule opens a destination.</span>
				</li>
			</ul>
		</article>
	);
}

// ── refused requests ─────────────────────────────────────────────────────

function RefusedCard({
	c,
	runId,
	openId,
	hl,
	hlRefusal,
	onHover,
}: {
	c: Constraints;
	runId: number;
	openId: number | undefined;
	hl: string | undefined;
	/** The refusal under the pointer: then only it is marked, not every refusal of its rule. */
	hlRefusal: number | undefined;
	onHover: (k: string | undefined, refusal?: number) => void;
}) {
	const [actor, setActor] = useState("all");
	const actors = new Map<string, { name: string; n: number }>();
	for (const b of c.refused) actors.set(actorKey(b), { name: b.actor === "planner" ? "Planner" : `Worker #${b.intent?.id ?? "?"}`, n: (actors.get(actorKey(b))?.n ?? 0) + b.count });
	const total = c.refused.reduce((n, b) => n + b.count, 0);
	const shown = c.refused.filter((b) => actor === "all" || actorKey(b) === actor);
	const targets = new Set(c.refused.map((b) => b.target)).size;
	const linked = (b: Refusal) =>
		hlRefusal !== undefined ? b.id === hlRefusal : hl === "default" ? !b.rule_id && b.action !== "sandbox" : hl !== undefined && b.rule_id === hl;
	return (
		<article class="card card--5 kcard">
			<header class="card__head">
				<h3 class="card__title">Refused</h3>
				<span class="card__note">{total ? `${plural(total, "request")} to ${plural(targets, "destination")} · newest first` : "Nothing yet"}</span>
			</header>
			{!total ? (
				<p class="card__empty">No request has been refused in this run.</p>
			) : (
				<>
					{actors.size > 1 && (
						<div class="kfilter" role="group" aria-label="Show">
							<button type="button" class="chip" aria-pressed={actor === "all"} onClick={() => setActor("all")}>
								All<span class="chip__n num">{total}</span>
							</button>
							{[...actors].map(([k, a]) => (
								<button key={k} type="button" class="chip" aria-pressed={actor === k} onClick={() => setActor(k)}>
									{a.name}
									<span class="chip__n num">{a.n}</span>
								</button>
							))}
						</div>
					)}
					<ul class="krefs">
						{shown.map((b) => (
							<li key={b.id}>
								<a
									class={`kref${linked(b) ? " kref--hl" : ""}`}
									href={href({ view: "constraints", id: b.id, run: runId })}
									onClick={onLink}
									aria-current={openId === b.id ? "true" : undefined}
									data-id={b.id}
									onMouseEnter={() => onHover(b.rule_id ?? (b.action === "sandbox" ? undefined : "default"), b.id)}
									onMouseLeave={() => onHover(undefined)}
								>
									<span class="kref__n num">{b.count}×</span>
									<span class="kref__what mono" data-tip={b.target} data-tip-clip>
										{b.action === "sandbox" ? "sandbox" : b.target}
									</span>
									<span class="kref__when num">{span(b.first_at, b.last_at)}</span>
									<span class="kref__meta">
										<span>{who(b)}</span>
										<span class="kref__why">{why(b)}</span>
									</span>
								</a>
							</li>
						))}
					</ul>
				</>
			)}
		</article>
	);
}

// ── advisories, versions, what inspection changes ────────────────────────

function AdvisoriesCard({ c }: { c: Constraints }) {
	const a = c.policy!.advisories;
	return (
		<article class="card card--7">
			<header class="card__head">
				<h3 class="card__title">Advisories</h3>
				<span class="card__note">Told to the model. Nothing enforces them</span>
			</header>
			{a.length ? (
				<ul class="card__body kadv">
					{a.map((x) => (
						<li key={x.text} class={x.on ? undefined : "kadv--off"}>
							<span class={x.on ? "kadv__on" : "kadv__off"}>{x.on ? "On" : "Off"}</span>
							<span>{x.text}</span>
						</li>
					))}
				</ul>
			) : (
				<p class="card__empty card__empty--plain">No advisories.</p>
			)}
		</article>
	);
}

function VersionsCard({ c }: { c: Constraints }) {
	return (
		<article class="card card--5">
			<header class="card__head">
				<h3 class="card__title">Versions</h3>
				<span class="card__note">Each change needs your approval</span>
			</header>
			<ul class="card__body kver">
				{c.versions.map((v, i) => (
					<li key={v.version}>
						<strong class="num">v{v.version}</strong>
						<span>
							{v.changes[0]}
							{v.changes.length > 1 && <span class="kver__more"> and {v.changes.length - 1} more</span>}
							{i === 0 && <span class="kver__cur">In force</span>}
						</span>
						<span class="kver__when num">{time(v.approved_at)}</span>
						<p>{v.reason}</p>
					</li>
				))}
			</ul>
		</article>
	);
}

function NotesCard({ c }: { c: Constraints }) {
	return (
		<article class="card card--12">
			<details class="knotes">
				<summary>
					<b>What HTTP inspection changes</b>
					<span>On because the policy has http.request rules</span>
				</summary>
				<ul>
					{c.inspection_notes.map((n) => (
						<li key={n}>{n.charAt(0).toUpperCase() + n.slice(1)}.</li>
					))}
				</ul>
			</details>
		</article>
	);
}

// ── one refusal ──────────────────────────────────────────────────────────

function RefusalPane({ runId, id, onClose }: { runId: number; id: number; onClose: () => void }) {
	const res = useResource<RefusalDetail>(`/api/runs/${runId}/refusals/${id}`);
	const b = res.data;
	const skeleton = useDelayed(res.loading && !b);
	const what =
		b?.action === "http.request" ? (
			<>
				A request (<span class="pixel">http.request</span>): <M>{b.target}</M>
			</>
		) : b?.action === "net.connect" ? (
			<>
				A connection (<span class="pixel">net.connect</span>) to <M>{b.parts.host}</M>
				{b.parts.port ? (
					<>
						{" "}
						on port <M>{b.parts.port}</M>
					</>
				) : null}
			</>
		) : b?.action === "browser.use" ? (
			"Starting the headless browser"
		) : b?.action === "ghidra.use" ? (
			"Using Ghidra"
		) : (
			"Starting the sandbox for a command"
		);
	return (
		<aside class="pane" aria-label="Refused request" style={{ "--bar": "var(--red)" }}>
			<div class="pane__bar">
				<button type="button" class="btn btn--tertiary btn--small pane__back" onClick={onClose}>
					<Icon name="back" />
					Constraints
				</button>
				<span class="num">Refused request</span>
				<button type="button" class="btn btn--tertiary btn--small btn--icon" aria-label="Close" data-tip="Close (Esc)" onClick={onClose}>
					<Icon name="close" />
				</button>
			</div>
			{res.error && !b ? (
				<div class="pane__body">
					<Callout tone="error">This refusal could not be loaded: {res.error.message}.</Callout>
				</div>
			) : !b ? (
				skeleton && (
					<div class="pane__skeleton">
						<span class="skeleton skeleton--title" />
						<span class="skeleton" />
					</div>
				)
			) : (
				<div class="pane__body">
					<header>
						<h2 class="pane__title">
							<span class="mono kpane__target">{b.action === "sandbox" ? "sandbox" : b.target}</span> was refused {b.count === 1 ? "once" : `${b.count} times`}
						</h2>
						<div class="pane__class">
							<span class="tag tag--failed">{b.rule_id ? `Denied by ${b.rule_id}` : b.action === "sandbox" ? "Sandbox failure" : "No rule allows it"}</span>
							{b.policy_version && <span>Policy v{b.policy_version}</span>}
						</div>
					</header>
					<dl class="facts">
						<dt>What</dt>
						<dd>
							<span>{what}</span>
						</dd>
						<dt>Who</dt>
						<dd>{who(b).replace(" · ", ", ")}</dd>
						<dt>When</dt>
						<dd class="num">
							{span(b.first_at, b.last_at)}
							{b.count > 1 ? `, ${b.count} attempts` : ""}
						</dd>
						<dt>Stopped by</dt>
						<dd>
							{b.decided_by ? (
								<span>
									Rule {b.decided_by.id}: {b.decided_by.effect} {b.decided_by.text}
									{b.decided_by.note ? ` (${b.decided_by.note})` : ""}
								</span>
							) : b.action === "sandbox" ? (
								<span>{b.reason}</span>
							) : (
								<span>The default: no allow rule names this destination</span>
							)}
						</dd>
					</dl>
					<section class="section">
						<h3 class="section__title">Commands that tried</h3>
						{b.commands.length ? (
							<ul class="tools kpane__tools">
								{b.commands.map((t) => (
									<li key={t.id} class={`tool tool--open${t.state === "error" ? " tool--error" : ""}`}>
										<div class="tool__line">
											<span class="tool__name">bash</span>
											<span class="tool__summary mono">
												<Highlight text={t.summary} lang="shell" />
											</span>
											<span class="tool__state small num">{t.state === "error" ? "failed" : time(t.at)}</span>
										</div>
										{t.detail && (
											<pre class="mono tool__output">
												<Highlight text={t.detail} kinds={OUTPUT} />
											</pre>
										)}
									</li>
								))}
							</ul>
						) : (
							<p class="section__empty">No recorded command matches this refusal. Commands are recorded when the setting activityLog is on.</p>
						)}
					</section>
					{b.closest.length > 0 && (
						<section class="section">
							<h3 class="section__title">{b.decided_by ? "The rule that refused it" : "Closest rules"}</h3>
							<ul class="kclose">
								{b.closest.map((r) => (
									<li key={r.id}>
										<span class={`keffect keffect--${r.effect}`}>{r.effect === "allow" ? "Allow" : "Deny"}</span>
										<span>
											<span class="pixel kclose__id">{r.id}</span> <M>{r.text}</M>
										</span>
										<span class="kclose__why">{r.why}</span>
									</li>
								))}
							</ul>
						</section>
					)}
					<section class="section">
						<h3 class="section__title">To allow it</h3>
						{b.suggestion ? (
							<div class="prose">
								<p>If this destination is in scope, ask for it in the security review session in opencode (the planner then proposes it), or switch rules in the control panel (ctrl+], Rules of engagement). Either way the new policy needs your approval before it applies.</p>
								<CodeBlock text={b.suggestion} />
							</div>
						) : b.decided_by ? (
							<p class="prose">
								Rule {b.decided_by.id} refuses this on purpose. It would have to be switched off in the control panel of opencode (ctrl+], Rules of engagement).
							</p>
						) : (
							<p class="prose">This refusal is not about a destination. See the reason above.</p>
						)}
					</section>
				</div>
			)}
		</aside>
	);
}

// ── the view ─────────────────────────────────────────────────────────────

export function ConstraintsView({ runId, openId }: { runId: number; openId: number | undefined }) {
	const res = useResource<Constraints>(`/api/runs/${runId}/constraints`);
	// What the pointer is on: a rule marks its refusals; a refusal marks itself and its rule.
	const [hl, setHl] = useState<string | undefined>();
	const [hlRefusal, setHlRefusal] = useState<number | undefined>();
	const hover = (k: string | undefined, refusal?: number) => {
		setHl(k);
		setHlRefusal(refusal);
	};
	const close = () => navigate(href({ view: "constraints" }));
	useEffect(() => {
		if (openId === undefined) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape" && !e.metaKey && !e.ctrlKey && !e.altKey) {
				e.preventDefault();
				close();
			}
		};
		addEventListener("keydown", onKey);
		return () => removeEventListener("keydown", onKey);
	}, [openId]);
	const c = res.data;
	if (res.error && !c)
		return (
			<Callout
				tone="error"
				action={
					<button type="button" class="btn btn--secondary btn--small" onClick={res.retry}>
						Try again
					</button>
				}
			>
				The rules could not be loaded: {res.error.message}.
			</Callout>
		);
	if (!c) return null;
	const open = openId !== undefined && c.refused.some((b) => b.id === openId) ? openId : undefined;
	return (
		<div class={`kv${open !== undefined ? " kv--open" : ""}`}>
			<div class="kv__head">
				<Statement parts={statement(c)} />
				<State c={c} />
			</div>
			{c.policy ? (
				<div class="dash">
					<RulesCard c={c} hl={hl} onHover={hover} />
					<RefusedCard c={c} runId={runId} openId={open} hl={hl} hlRefusal={hlRefusal} onHover={hover} />
					<AdvisoriesCard c={c} />
					<VersionsCard c={c} />
					{c.policy.inspection && <NotesCard c={c} />}
				</div>
			) : (
				<Callout tone="warning">The planner proposes the rules with the scope, and they apply once you approve them in opencode. Until then every connection from the shell is refused.</Callout>
			)}
			{open !== undefined && <RefusalPane runId={runId} id={open} onClose={close} />}
		</div>
	);
}
