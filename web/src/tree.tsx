// The components of the Overview (docs/web-ui/DESIGN.md §5.5): one tab per category, and in it the
// components as a tree, so the reviewer sees what the target is made of. A mark at the start of every
// row tells at a glance where findings are: on the component itself (filled), somewhere below it
// (outlined), being worked on, examined with nothing found, or not examined yet.
import { memo } from "preact/compat";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { type Store, useStore } from "./client.ts";
import { Spinner } from "./components.tsx";
import { categoryName, plural, SEVERITY_NAME } from "./format.ts";
import { href, onLink } from "./router.ts";
import { type MapNode, type Overview, SEVERITIES, type Severity } from "./types.ts";

/**
 * What the pointer is over, shared by the timeline and the components without rendering the rest of
 * the Overview: the worker under the pointer on the timeline (`ping`), and the workers of the component
 * under it (`linked`).
 */
export interface Hover {
	ping: Store<number | undefined>;
	linked: Store<readonly number[]>;
}
export const NO_IDS: readonly number[] = [];

const CATEGORIES = ["web", "code", "mobile", "binary"] as const;
/** This many or more siblings that nobody has looked at fold into one row. */
const FOLD_AT = 4;

const KIND: Record<string, string> = {
	"web.origin": "origin",
	"web.endpoint": "endpoint",
	"web.parameter": "parameter",
	"code.repository": "repository",
	"code.file": "file",
	"code.function": "function",
	"code.dependency": "dependency",
};
/** A relation read from either end. */
const REL: Record<string, [string, string]> = {
	implemented_by: ["Implemented by", "Implements"],
	calls: ["Calls", "Called by"],
	depends_on: ["Depends on", "Used by"],
	built_from: ["Built from", "Builds"],
	exposes: ["Exposes", "Exposed by"],
};

type Finding = MapNode["findings"][number];
interface Info {
	node: MapNode;
	kids: MapNode[];
	/** Distinct findings on this component and below it, worst first. */
	below: Finding[];
}

const rank = (s: Severity) => SEVERITIES.indexOf(s);
const kindName = (kind: string) => KIND[kind] ?? kind.replace(/^[a-z]+\./, "");

function analyse(nodes: MapNode[]): Map<number, Info> {
	const kids = new Map<number | null, MapNode[]>();
	for (const n of nodes) {
		const list = kids.get(n.parent_id);
		if (list) list.push(n);
		else kids.set(n.parent_id, [n]);
	}
	const info = new Map<number, Info>();
	const visit = (n: MapNode): Finding[] => {
		const seen = new Map(n.findings.map((f) => [f.id, f]));
		for (const k of kids.get(n.id) ?? []) for (const f of visit(k)) seen.set(f.id, f);
		const below = [...seen.values()].sort((a, b) => rank(a.severity) - rank(b.severity) || a.id - b.id);
		info.set(n.id, { node: n, kids: kids.get(n.id) ?? [], below });
		return below;
	};
	for (const r of kids.get(null) ?? []) visit(r);
	return info;
}

/** Findings first (worst first), then work in progress, then examined, then the rest; by name within. */
function order(info: Map<number, Info>) {
	const key = (n: MapNode) => {
		const b = info.get(n.id)!.below;
		return [b.length ? rank(b[0]!.severity) : 9, n.active ? 0 : 1, n.examined ? 0 : 1] as const;
	};
	return (a: MapNode, b: MapNode) => {
		const ka = key(a);
		const kb = key(b);
		for (let i = 0; i < 3; i++) if (ka[i] !== kb[i]) return ka[i]! - kb[i]!;
		return a.name.localeCompare(b.name);
	};
}

const quiet = (i: Info) => !i.node.examined && !i.node.active && !i.below.length && !i.kids.length;

type Row =
	| { type: "node"; info: Info; depth: number; trail: boolean[]; last: boolean }
	| { type: "fold"; parent: number; count: number; depth: number; trail: boolean[] }
	| { type: "group"; name: string };

function rows(roots: MapNode[], info: Map<number, Info>, opts: { onlyFindings: boolean; collapsed: Set<number>; unfolded: Set<number> }): Row[] {
	const out: Row[] = [];
	const sort = order(info);
	const keep = (n: MapNode) => !opts.onlyFindings || info.get(n.id)!.below.length > 0;
	const walk = (n: MapNode, depth: number, trail: boolean[], last: boolean) => {
		const i = info.get(n.id)!;
		out.push({ type: "node", info: i, depth, trail, last });
		if (opts.collapsed.has(n.id)) return;
		const kids = i.kids.filter(keep).sort(sort);
		const still = new Set(kids.filter((k) => quiet(info.get(k.id)!)));
		const fold = still.size >= FOLD_AT && !opts.unfolded.has(n.id);
		const shown = fold ? kids.filter((k) => !still.has(k)) : kids;
		const sub = depth ? [...trail, !last] : [];
		shown.forEach((k, j) => walk(k, depth + 1, sub, j === shown.length - 1 && !fold));
		if (fold) out.push({ type: "fold", parent: n.id, count: still.size, depth: depth + 1, trail: sub });
	};
	// Dependencies have no parent of their own; they are listed together after the trees.
	const own = roots.filter((r) => r.kind !== "code.dependency" && keep(r)).sort(sort);
	const deps = roots.filter((r) => r.kind === "code.dependency" && keep(r)).sort(sort);
	for (const r of own) walk(r, 0, [], true);
	if (deps.length) {
		out.push({ type: "group", name: "Dependencies" });
		for (const d of deps) walk(d, 0, [], true);
	}
	return out;
}

// ── pieces of a row ──────────────────────────────────────────────────────

function Mark({ i }: { i: Info }) {
	const n = i.node;
	if (n.findings.length) {
		const s = n.findings[0]!.severity;
		return <span class={`cmark cmark--sev sevfill--${s}`} role="img" aria-label={`${SEVERITY_NAME[s]} finding here`} data-tip={`${SEVERITY_NAME[s]} finding here`} />;
	}
	if (i.below.length) {
		const s = i.below[0]!.severity;
		return <span class={`cmark cmark--below cbelow--${s}`} role="img" aria-label={`${SEVERITY_NAME[s]} finding further down`} data-tip={`${SEVERITY_NAME[s]} finding further down`} />;
	}
	if (n.active) return <Spinner class="cmark cmark--live" title="Being worked on now" />;
	if (n.examined) return <span class="cmark cmark--seen" role="img" aria-label="Examined, nothing found" data-tip="Examined, nothing found" />;
	return <span class="cmark cmark--none" role="img" aria-label="Not examined yet" data-tip="Not examined yet" />;
}

function Name({ n }: { n: MapNode }) {
	if (n.kind === "web.endpoint") {
		const m = /^([A-Z]+)\s+(.*)$/.exec(n.name);
		if (m)
			return (
				<span class="cname mono" data-tip={n.name} data-tip-clip>
					<span class="cname__method">{m[1]}</span>
					{m[2]}
				</span>
			);
	}
	return (
		<span class="cname mono" data-tip={n.name} data-tip-clip>
			{n.name}
			{n.kind === "code.function" && <span class="cname__paren">()</span>}
		</span>
	);
}

function Guides({ trail, last, depth }: { trail: boolean[]; last: boolean; depth: number }) {
	if (!depth) return null;
	return (
		<>
			{trail.map((more, k) => (
				<span key={k} class={`tg${more ? " tg--line" : ""}`} />
			))}
			<span class={`tg tg--${last ? "end" : "tee"}`} />
		</>
	);
}

function Worker({ n, running }: { n: MapNode; running: Set<number> }) {
	if (!n.intents.length) return <span class="cwho" />;
	const live = n.active ? n.intents.filter((i) => running.has(i)) : [];
	const shown = live[0] ?? n.intents[n.intents.length - 1]!;
	const more = n.intents.length - 1;
	return (
		<span class={`cwho num${live.length ? " cwho--live" : ""}`} data-tip={`Worked on by ${n.intents.map((i) => `#${i}`).join(", ")}${live.length ? "; running now" : ""}`}>
			{live.length > 0 && <Spinner />}#{shown}
			{more > 0 && <small> +{more}</small>}
		</span>
	);
}

function Count({ i }: { i: Info }) {
	if (!i.below.length) return <span class="ccount" />;
	// A component with findings of its own and nothing below: the finding itself, to open.
	if (!i.kids.length || i.below.length === i.node.findings.length) {
		const [f, ...rest] = i.node.findings;
		if (f)
			return (
				<span class="ccount">
					<a class="ccount__link num" href={href({ view: "findings", id: f.id })} onClick={(e) => (e.stopPropagation(), onLink(e))} data-tip={f.title}>
						#{f.id}
					</a>
					{rest.length > 0 && <small class="num">+{rest.length}</small>}
				</span>
			);
	}
	const per = new Map<Severity, number>();
	for (const f of i.below) per.set(f.severity, (per.get(f.severity) ?? 0) + 1);
	return (
		<span class="ccount" data-tip={`${plural(i.below.length, "finding")} here and below`}>
			{SEVERITIES.filter((s) => per.has(s)).map((s) => (
				<span key={s} class="ccount__sev">
					<span class={`sq sevfill--${s}`} aria-hidden="true" />
					<span class="num" aria-label={`${per.get(s)} ${s}`}>
						{per.get(s)}
					</span>
				</span>
			))}
		</span>
	);
}

function Detail(props: { i: Info; o: Overview; nodes: Map<number, MapNode>; onWorker: (id: number) => void; onGo: (id: number) => void; depth: number; trail: boolean[] }) {
	const { i, o, nodes, onWorker, onGo } = props;
	const n = i.node;
	const titles = new Map(o.intents.map((x) => [x.id, x.title]));
	const rel = o.components.edges.flatMap((e) =>
		e.src === n.id && nodes.has(e.dst) ? [{ label: REL[e.rel]?.[0] ?? e.rel, other: nodes.get(e.dst)! }] : e.dst === n.id && nodes.has(e.src) ? [{ label: REL[e.rel]?.[1] ?? e.rel, other: nodes.get(e.src)! }] : [],
	);
	const path = (m: MapNode) => {
		const parent = m.parent_id !== null ? nodes.get(m.parent_id) : undefined;
		return m.kind === "code.function" && parent ? `${parent.name} › ${m.name}()` : m.name;
	};
	const others = i.below.filter((f) => !n.findings.some((x) => x.id === f.id));
	return (
		<li class="cdetail" style={{ "--d": String(props.depth) }}>
			<dl>
				{n.findings.length > 0 && (
					<>
						<dt>{n.findings.length === 1 ? "Finding" : "Findings"}</dt>
						<dd>
							{n.findings.map((f) => (
								<a key={f.id} class="cdlink" href={href({ view: "findings", id: f.id })} onClick={onLink}>
									<span class={`sev sev--${f.severity}`}>{SEVERITY_NAME[f.severity]}</span>
									<span class="cdlink__text">{f.title}</span>
									<span class="num cdim">#{f.id}</span>
								</a>
							))}
						</dd>
					</>
				)}
				{others.length > 0 && (
					<>
						<dt>Below it</dt>
						<dd>
							{others.map((f) => (
								<a key={f.id} class="cdlink" href={href({ view: "findings", id: f.id })} onClick={onLink}>
									<span class={`sev sev--${f.severity}`}>{SEVERITY_NAME[f.severity]}</span>
									<span class="cdlink__text">{f.title}</span>
									<span class="num cdim">#{f.id}</span>
								</a>
							))}
						</dd>
					</>
				)}
				{n.intents.length > 0 && (
					<>
						<dt>Worked on by</dt>
						<dd>
							{n.intents.map((id) => (
								<button key={id} type="button" class="cdlink" onClick={() => onWorker(id)} data-tip="Show its activity">
									<span class="num cdim">#{id}</span>
									<span class="cdlink__text">{titles.get(id) ?? ""}</span>
								</button>
							))}
						</dd>
					</>
				)}
				{rel.map((r) => (
					<>
						<dt key={`t${r.other.id}`}>{r.label}</dt>
						<dd key={`d${r.other.id}`}>
							<button type="button" class="cdlink" onClick={() => onGo(r.other.id)}>
								<span class="mono cdlink__text">{path(r.other)}</span>
								<span class="cdim">in {categoryName(r.other.category)}</span>
							</button>
						</dd>
					</>
				))}
				<dt>Kind</dt>
				<dd>
					<span>
						<span class="pixel cdim">{n.kind}</span>
						{n.facts > 0 && <span class="cdim"> · {plural(n.facts, "fact")}</span>}
						{!n.examined && !n.active && <span class="cdim"> · not examined yet</span>}
					</span>
				</dd>
			</dl>
		</li>
	);
}

// ── the card ─────────────────────────────────────────────────────────────

/** What a row does; one object for every row, made once. */
interface RowActions {
	open: (id: number) => void;
	toggle: (id: number) => void;
	enter: (intents: readonly number[]) => void;
	leave: () => void;
}

type NodeRow = Extract<Row, { type: "node" }>;

/** One component of the tree. Rendered again only when what it shows changes. */
const TreeRow = memo(function TreeRow(props: { r: NodeRow; first: boolean; isOpen: boolean; folded: boolean; hl: boolean; running: Set<number>; act: RowActions }) {
	const { r, first, isOpen, folded, hl, running, act } = props;
	const n = r.info.node;
	const tone = r.info.below.length ? "found" : n.active ? "live" : n.examined ? "seen" : "none";
	const branch = r.info.kids.length > 0;
	return (
		<li
			data-id={n.id}
			role="treeitem"
			tabIndex={first ? 0 : -1}
			aria-expanded={branch ? !folded : undefined}
			aria-level={r.depth + 1}
			class={`crow crow--${tone}${r.depth === 0 ? " crow--root" : ""}${isOpen ? " crow--open" : ""}${hl ? " crow--hl" : ""}`}
			onClick={() => act.open(n.id)}
			onKeyDown={(e) => {
				if (e.key === "Enter" || e.key === " ") {
					e.preventDefault();
					act.open(n.id);
				}
			}}
			onMouseEnter={() => act.enter(n.intents)}
			onMouseLeave={act.leave}
		>
			<Mark i={r.info} />
			<span class="ctree">
				<Guides trail={r.trail} last={r.last} depth={r.depth} />
				{branch ? (
					<button
						type="button"
						class={`ccaret${folded ? "" : " ccaret--open"}`}
						tabIndex={-1}
						aria-label={folded ? "Unfold" : "Fold"}
						onClick={(e) => {
							e.stopPropagation();
							act.toggle(n.id);
						}}
					/>
				) : (
					r.depth > 0 && <span class="ccaret ccaret--leaf" />
				)}
				<Name n={n} />
			</span>
			<span class="ckind">{kindName(n.kind)}</span>
			<Worker n={n} running={running} />
			<Count i={r.info} />
		</li>
	);
});

/**
 * The card. The tree is worked out again only when the components or the reviewer's choices change,
 * and each row is rendered again only when its own marks do: pointing at a worker on the timeline
 * lights its components without rendering the whole tree.
 */
export const ComponentTree = memo(function ComponentTree(props: { o: Overview; hover: Hover; onWorker: (id: number) => void }) {
	const { o, hover, onWorker } = props;
	const ping = useStore(hover.ping);
	const nodes = o.components.nodes;
	const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
	const info = useMemo(() => analyse(nodes), [nodes]);
	const running = useMemo(() => new Set(o.intents.filter((i) => i.state === "running").map((i) => i.id)), [o.intents]);
	// Per category: how many components, and the worst finding on any of them.
	const stats = useMemo(() => {
		const out = new Map<string, { count: number; worst: Severity | undefined }>();
		for (const n of nodes) {
			const s = out.get(n.category) ?? { count: 0, worst: undefined };
			s.count++;
			for (const f of n.findings) if (!s.worst || rank(f.severity) < rank(s.worst)) s.worst = f.severity;
			out.set(n.category, s);
		}
		return out;
	}, [nodes]);
	const cats = CATEGORIES.filter((c) => stats.has(c));
	const worstOf = (c: string) => stats.get(c)?.worst;
	// The tab with the worst finding opens first; the reviewer's choice stays while the data changes.
	const first = [...cats].sort((a, b) => (worstOf(a) ? rank(worstOf(a)!) : 9) - (worstOf(b) ? rank(worstOf(b)!) : 9))[0];
	const [tab, setTab] = useState<string | undefined>();
	const cat = tab && cats.includes(tab as never) ? tab : first;
	const [onlyFindings, setOnlyFindings] = useState(false);
	const [collapsed, setCollapsed] = useState<Set<number>>(new Set());
	const [unfolded, setUnfolded] = useState<Set<number>>(new Set());
	const [open, setOpen] = useState<number | undefined>();
	const [flash, setFlash] = useState<number | undefined>();
	const list = useRef<HTMLUListElement>(null);

	const shown = useMemo(() => {
		const roots = nodes.filter((n) => n.category === cat && (n.parent_id === null || !byId.has(n.parent_id)));
		return rows(roots, info, { onlyFindings, collapsed, unfolded });
	}, [nodes, byId, info, cat, onlyFindings, collapsed, unfolded]);
	const { examined, withFindings } = useMemo(() => ({ examined: nodes.filter((n) => n.examined).length, withFindings: nodes.filter((n) => n.findings.length).length }), [nodes]);
	// Which categories hold a component the worker under the pointer worked on.
	const pinged = useMemo(() => new Set(ping === undefined ? [] : nodes.filter((n) => n.intents.includes(ping)).map((n) => n.category)), [nodes, ping]);

	const act = useMemo<RowActions>(
		() => ({
			open: (id) => setOpen((cur) => (cur === id ? undefined : id)),
			toggle: (id) =>
				setCollapsed((cur) => {
					const next = new Set(cur);
					if (next.has(id)) next.delete(id);
					else next.add(id);
					return next;
				}),
			enter: (intents) => hover.linked.set(intents),
			leave: () => hover.linked.set(NO_IDS),
		}),
		[hover],
	);

	// A related component in another tab: switch to it, open its branch, and bring it into view.
	const go = (id: number) => {
		const target = byId.get(id);
		if (!target) return;
		setTab(target.category);
		setOnlyFindings(false);
		const up = new Set(collapsed);
		const opened = new Set(unfolded);
		for (let p = target.parent_id; p !== null; p = byId.get(p)?.parent_id ?? null) {
			up.delete(p);
			opened.add(p);
		}
		setCollapsed(up);
		setUnfolded(opened);
		setOpen(undefined);
		setFlash(id);
	};
	useEffect(() => {
		if (flash === undefined) return;
		list.current?.querySelector<HTMLElement>(`[data-id="${flash}"]`)?.scrollIntoView({ block: "nearest" });
		list.current?.querySelector<HTMLElement>(`[data-id="${flash}"]`)?.focus({ preventScroll: true });
		const t = setTimeout(() => setFlash(undefined), 1600);
		return () => clearTimeout(t);
	}, [flash]);

	// Arrow keys move between rows; left and right fold and unfold a branch; Enter opens a row.
	const onKey = (e: KeyboardEvent) => {
		const items = [...(list.current?.querySelectorAll<HTMLElement>(".crow") ?? [])];
		const at = items.indexOf(document.activeElement as HTMLElement);
		if (at < 0) return;
		const el = items[at]!;
		const id = Number(el.dataset.id);
		if (e.key === "ArrowDown" || e.key === "ArrowUp") {
			e.preventDefault();
			items[Math.max(0, Math.min(items.length - 1, at + (e.key === "ArrowDown" ? 1 : -1)))]?.focus();
		} else if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && id && info.get(id)?.kids.length) {
			e.preventDefault();
			const next = new Set(collapsed);
			if (e.key === "ArrowLeft") next.add(id);
			else next.delete(id);
			setCollapsed(next);
		}
	};

	return (
		<article class="card card--12 ccard">
			<header class="card__head">
				<h3 class="card__title">Components</h3>
				<span class="card__note">
					{plural(nodes.length, "component")} · {examined} examined · {withFindings} with findings
				</span>
			</header>
			{!nodes.length ? (
				<p class="card__empty">No components recorded yet. Workers record what they examine as they go.</p>
			) : (
				<>
					<div class="ctabs">
						<div class="ctabs__list" role="tablist" aria-label="Categories">
							{cats.map((c) => {
								const worst = worstOf(c);
								const linked = pinged.has(c);
								return (
									<button
										key={c}
										type="button"
										class={`chip${linked && c !== cat ? " chip--linked" : ""}`}
										role="tab"
										aria-selected={c === cat}
										aria-pressed={c === cat}
										onClick={() => {
											setTab(c);
											setOpen(undefined);
										}}
									>
										{worst && <span class={`sq sevfill--${worst}`} role="img" aria-label={`Worst finding: ${SEVERITY_NAME[worst]}`} data-tip={`Worst finding: ${SEVERITY_NAME[worst]}`} />}
										{categoryName(c)}
										<span class="chip__n num">{stats.get(c)!.count}</span>
									</button>
								);
							})}
						</div>
						<label class="check ctabs__only">
							<input type="checkbox" checked={onlyFindings} onChange={(e) => setOnlyFindings((e.target as HTMLInputElement).checked)} />
							Only with findings
						</label>
					</div>
					<div class="ccols" aria-hidden="true">
						<span />
						<span>Name</span>
						<span>Kind</span>
						<span>Worker</span>
						<span class="ccols__r">Findings</span>
					</div>
					<div class="cscroll">
						{!shown.length ? (
							<p class="card__empty card__empty--plain">No findings in {categoryName(cat ?? "")} yet.</p>
						) : (
							<ul ref={list} class="ctreelist" role="tree" aria-label={`${categoryName(cat ?? "")} components`} onKeyDown={onKey}>
								{shown.map((r, k) => {
									if (r.type === "group")
										return (
											<li key={`g${k}`} class="cgroup" role="presentation">
												{r.name}
											</li>
										);
									if (r.type === "fold")
										return (
											<li key={`f${r.parent}`} class="crow crow--fold" role="treeitem" tabIndex={-1} data-id="0" onClick={() => setUnfolded(new Set([...unfolded, r.parent]))}>
												<span class="cmark cmark--none" />
												<span class="ctree">
													<Guides trail={r.trail} last depth={r.depth} />
													<span class="ccaret ccaret--more" />
													<span class="cfold">{r.count} more not examined</span>
												</span>
												<span />
												<span />
												<span />
											</li>
										);
									const n = r.info.node;
									const isOpen = open === n.id;
									return [
										<TreeRow
											key={n.id}
											r={r}
											first={k === 0}
											isOpen={isOpen}
											folded={collapsed.has(n.id)}
											hl={(ping !== undefined && n.intents.includes(ping)) || flash === n.id}
											running={running}
											act={act}
										/>,
										isOpen && <Detail key={`d${n.id}`} i={r.info} o={o} nodes={byId} onWorker={onWorker} onGo={go} depth={r.depth} trail={r.trail} />,
									];
								})}
							</ul>
						)}
					</div>
					<div class="card__body ccard__foot">
						<ul class="clegend" aria-label="Marks">
							<li>
								<span class="cmark cmark--sev sevfill--high" />
								Finding
							</li>
							<li>
								<span class="cmark cmark--below cbelow--high" />
								Finding below
							</li>
							<li>
								<Spinner class="cmark cmark--live" />
								In progress
							</li>
							<li>
								<span class="cmark cmark--seen" />
								Examined, none found
							</li>
							<li>
								<span class="cmark cmark--none" />
								Not examined
							</li>
						</ul>
					</div>
				</>
			)}
		</article>
	);
});
