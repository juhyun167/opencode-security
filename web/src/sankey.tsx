// A flow diagram (docs/web-ui/DESIGN.md §5.5): columns of nodes, and ribbons that carry findings from
// one column to the next. The Overview uses it for severity, then family of weakness, then type. Color
// belongs to the first column: its bars and the ribbons that leave it. The other bars and the ribbons
// after the second column are gray, and resting on a node lights the paths through it.
//
// The diagram is a set of named numbers (tops and heights of nodes and ribbon ends). A change while the
// page is open (a finding arrives, one is dismissed, a family overtakes another) moves each number from
// its old value to its new one: nodes grow, shrink, and change places. A node or ribbon that appears
// grows from nothing where it will stand, and one that goes away shrinks where it stood.
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { useRises } from "./components.tsx";
import { plural } from "./format.ts";
import { onLink } from "./router.ts";
import { BAR, bandId, layout, MIN_NODE, nodeId, type SankeyNode, type SankeyPath, type Values } from "./sankey-layout.ts";

export type { SankeyNode, SankeyPath };

/** From a node's bar to its label, which stands on the ribbons that leave the node. */
const LABEL_GAP = 9;
/** Width of the bar of a node after the first column. */
const RULE = 2;
/** How long a change takes to settle. */
const MOVE_MS = 720;

const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

const ease = (p: number) => (p < 0.5 ? 4 * p * p * p : 1 - (-2 * p + 2) ** 3 / 2);
const isSize = (name: string) => /\n(h|h0|h1)$/.test(name);
/** A number missing on one side of a move: a size grows from (or shrinks to) nothing; a place stays. */
const fill = (name: string, other: Values) => (isSize(name) ? 0 : other[name]!);

/**
 * The numbers on screen, moving to `target` whenever it changes. A change that arrives while the last
 * one still moves starts from where the numbers are. Nothing moves when the page opens, when `scope`
 * (the run, or the diagram's shape) changes, or when the user asked for reduced motion.
 */
function useTween(target: Values, scope: string): Values {
	const [shown, setShown] = useState(target);
	const at = useRef({ scope, values: target });
	const key = Object.entries(target)
		.map(([k, v]) => `${k}=${v.toFixed(2)}`)
		.join(",");
	useEffect(() => {
		const from = at.current.values;
		if (at.current.scope !== scope || reduced()) {
			at.current = { scope, values: target };
			return setShown(target);
		}
		const names = [...new Set([...Object.keys(from), ...Object.keys(target)])];
		const a = names.map((k) => from[k] ?? fill(k, target));
		const b = names.map((k) => target[k] ?? fill(k, from));
		if (a.every((n, i) => Math.abs(n - b[i]!) < 0.01)) return;
		const start = performance.now();
		let frame = 0;
		const step = (t: number) => {
			const p = Math.min(1, Math.max(0, (t - start) / MOVE_MS));
			const e = ease(p);
			const values = p < 1 ? Object.fromEntries(names.map((k, i) => [k, a[i]! + (b[i]! - a[i]!) * e])) : target;
			at.current = { scope, values };
			setShown(values);
			if (p < 1) frame = requestAnimationFrame(step);
		};
		frame = requestAnimationFrame(step);
		return () => cancelAnimationFrame(frame);
	}, [key, scope]);
	// A new scope shows its own numbers from its first render, not the last scope's for one frame.
	return at.current.scope === scope ? shown : target;
}

const f = (n: number) => n.toFixed(1);

/** A band from one height on the left to another on the right, bent in the middle. */
function ribbon(x0: number, x1: number, y0: number, h0: number, y1: number, h1: number): string {
	const m = f((x0 + x1) / 2);
	return `M${f(x0)},${f(y0)}C${m},${f(y0)} ${m},${f(y1)} ${f(x1)},${f(y1)}L${f(x1)},${f(y1 + h1)}C${m},${f(y1 + h1)} ${m},${f(y0 + h0)} ${f(x0)},${f(y0 + h0)}Z`;
}

/** The light that crosses the ribbons whose count grew: how long it travels, how long it waits for the ribbons to start moving, and its length. */
const SWEEP_MS = 1900;
const SWEEP_DELAY_MS = 180;
const SWEEP_LENGTH = 220;

/**
 * How far the light has travelled, from 0 to 1, while it travels; undefined otherwise. It starts again
 * whenever `key` (what it lights) changes to something, and does not run under reduced motion.
 */
function useSweep(key: string): number | undefined {
	const [at, setAt] = useState<number | undefined>();
	useEffect(() => {
		if (!key || reduced()) return setAt(undefined);
		const start = performance.now() + SWEEP_DELAY_MS;
		let frame = 0;
		const step = (t: number) => {
			const p = (t - start) / SWEEP_MS;
			setAt(p >= 1 ? undefined : Math.max(0, p));
			if (p < 1) frame = requestAnimationFrame(step);
		};
		frame = requestAnimationFrame(step);
		return () => cancelAnimationFrame(frame);
	}, [key]);
	return at;
}

type Hot = { c: number; key: string } | { band: [number, string, string, string] };

/**
 * `columns` lists every node each column may have, in the first column's order; `paths` says how many
 * findings pass through which nodes. A node is a thin bar with its count and name to the right of it.
 * `scope` is the run.
 */
export function Sankey({ scope, columns, paths, label }: { scope: unknown; columns: SankeyNode[][]; paths: SankeyPath[]; label: string }) {
	const box = useRef<HTMLDivElement>(null);
	const [width, setWidth] = useState(0);
	const [hot, setHot] = useState<Hot | undefined>();
	useLayoutEffect(() => {
		const el = box.current;
		if (!el) return;
		const measure = () => setWidth(el.clientWidth);
		measure();
		const ro = new ResizeObserver(measure);
		ro.observe(el);
		return () => ro.disconnect();
	}, []);
	const v = useTween(layout(columns, paths), `${String(scope)}/${columns.length}`);

	// What each name stood for, kept after it goes away so a shrinking node keeps its label.
	const known = useRef(new Map<string, SankeyNode>());
	columns.forEach((nodes, c) => nodes.forEach((n) => known.current.set(nodeId(c, n.key), n)));

	const counts: Record<string, number> = {};
	for (const p of paths) {
		if (p.n <= 0) continue;
		p.keys.forEach((k, c) => (counts[nodeId(c, k)] = (counts[nodeId(c, k)] ?? 0) + p.n));
		for (let s = 0; s + 1 < p.keys.length; s++) {
			const id = bandId(s, p.keys[0]!, p.keys[s]!, p.keys[s + 1]!);
			counts[id] = (counts[id] ?? 0) + p.n;
		}
	}
	// Lit for as long as the light travels: the ribbons it crosses and the counts that grew.
	const risen = useRises(counts, scope, SWEEP_DELAY_MS + SWEEP_MS + 100);
	const sweep = useSweep(
		Object.keys(counts)
			.filter((id) => id.startsWith('["b"') && risen.has(id))
			.join("|"),
	);

	// Horizontal places: every node is a thin bar with its label to the right of it. The labels of the
	// last column have the room after it; the others stand on the ribbons that leave their node.
	const last = columns.length - 1;
	const three = last > 1;
	const gr = three ? 200 : width < 440 ? 164 : 196;
	const stretch = (width - gr - BAR) / last;
	const colX = columns.map((_, c) => c * stretch);
	const room = (c: number) => (c === last ? gr : stretch) - BAR - LABEL_GAP - 6;
	// The light's middle: from before the first bars to past the last ones, slower at both ends.
	const sweepX = -SWEEP_LENGTH / 2 + (colX[last]! + BAR + SWEEP_LENGTH) * (sweep === undefined ? 0 : (1 - Math.cos(Math.PI * sweep)) / 2);

	const nodes: Array<{ id: string; c: number; key: string; y: number; h: number }> = [];
	const bands: Array<{ id: string; s: number; k0: string; a: string; b: string; y0: number; h0: number; y1: number; h1: number }> = [];
	for (const name of Object.keys(v)) {
		if (name.endsWith("\ny")) {
			const id = name.slice(0, -2);
			const [, c, key] = JSON.parse(id) as [string, number, string];
			nodes.push({ id, c, key, y: v[name]!, h: v[`${id}\nh`]! });
		} else if (name.endsWith("\ny0")) {
			const id = name.slice(0, -3);
			const [, s, k0, a, b] = JSON.parse(id) as [string, number, string, string, string];
			bands.push({ id, s, k0, a, b, y0: v[name]!, h0: v[`${id}\nh0`] ?? 0, y1: v[`${id}\ny1`] ?? v[name]!, h1: v[`${id}\nh1`] ?? 0 });
		}
	}

	// What the pointer rests on lights every path through it, from the first column to the last.
	const through = hot
		? paths.filter((p) => p.n > 0 && ("c" in hot ? p.keys[hot.c] === hot.key : p.keys[0] === hot.band[1] && p.keys[hot.band[0]] === hot.band[2] && p.keys[hot.band[0] + 1] === hot.band[3]))
		: undefined;
	const lit = (b: (typeof bands)[number]) => !through || through.some((p) => p.keys[0] === b.k0 && p.keys[b.s] === b.a && p.keys[b.s + 1] === b.b);
	const ink = (k0: string) => known.current.get(nodeId(0, k0))?.ink ?? "";
	const onPath = (c: number, key: string) => !through || through.some((p) => p.keys[c] === key);
	const place = (y: number, h: number) => ({ transform: `translateY(${f(y + h / 2)}px)`, opacity: String(Math.min(1, h / MIN_NODE)) });

	return (
		<div class={`sk${three ? " sk--three" : ""}`} ref={box} style={{ height: `${f(v.H ?? 0)}px` }} onMouseLeave={() => setHot(undefined)}>
			{width > 0 && (
				<svg class="sk__svg" width={width} height={Math.max(1, v.H ?? 0)} role="img" aria-label={label}>
					{/* One light for every ribbon that grew, from the first column's bars to the last column's: it moves at
					    an even pace across the whole width, so it leaves one stretch of ribbons as it enters the next. */}
					{sweep !== undefined && (
						<defs>
							<linearGradient id="sk-sweep" gradientUnits="userSpaceOnUse" x1={f(sweepX - SWEEP_LENGTH / 2)} x2={f(sweepX + SWEEP_LENGTH / 2)} y1="0" y2="0">
								<stop offset="0" class="sk__sweep-stop" stop-opacity="0" />
								<stop offset="0.5" class="sk__sweep-stop" stop-opacity="0.6" />
								<stop offset="1" class="sk__sweep-stop" stop-opacity="0" />
							</linearGradient>
						</defs>
					)}
					{bands.map((b) => {
						if ((b.h0 < 0.05 && b.h1 < 0.05) || b.s + 1 > last) return null;
						const d = ribbon(colX[b.s]! + BAR + 2, colX[b.s + 1]! - 2, b.y0, b.h0, b.y1, b.h1);
						const on = lit(b);
						const names = [b.a, b.b].map((k, i) => known.current.get(nodeId(b.s + i, k))?.name ?? k);
						return (
							<g
								key={b.id}
								onMouseEnter={() => setHot({ band: [b.s, b.k0, b.a, b.b] })}
								data-tip={`${plural(counts[b.id] ?? 0, "finding")}: ${b.s ? `${known.current.get(nodeId(0, b.k0))?.name ?? b.k0}, ` : ""}${names.join(" to ")}`}
							>
								<path d={d} class={`sk__link ${b.s ? "sk__link--plain" : ink(b.k0)}${!on ? " sk__link--dim" : hot ? " sk__link--hot" : ""}`} />
								{sweep !== undefined && risen.has(b.id) && <path d={d} class="sk__glint" fill="url(#sk-sweep)" />}
							</g>
						);
					})}
					{/* A node's bar: the first column's in its own color; the others in one quiet gray, thinner, so color keeps to severity. */}
					{nodes.map((n) =>
						n.h < 0.05 || n.c > last ? null : n.c === 0 ? (
							<rect key={n.id} x={f(colX[0]!)} y={f(n.y)} width={BAR} height={f(n.h)} class={ink(n.key)} />
						) : (
							<rect key={n.id} x={f(colX[n.c]! + BAR - RULE)} y={f(n.y)} width={RULE} height={f(n.h)} class={`sk__rule${onPath(n.c, n.key) ? "" : " sk__rule--dim"}`} />
						),
					)}
				</svg>
			)}
			{width > 0 &&
				nodes.map((n) => {
					if (n.h < 0.5 || n.c > last) return null;
					const node = known.current.get(n.id);
					const style = { ...place(n.y, n.h), left: `${f(colX[n.c]! + BAR + LABEL_GAP)}px`, maxWidth: `${f(Math.max(0, room(n.c)))}px` };
					const props = { key: n.id, class: `sk__label${n.c === last ? " sk__label--end" : ""}`, style, "data-tip": node?.title || undefined, onMouseEnter: () => setHot({ c: n.c, key: n.key }) };
					const body = [
						<strong class={`num${risen.has(n.id) ? " count--up" : ""}`}>{counts[n.id] ?? 0}</strong>,
						<span class="sk__name">{node?.name ?? n.key}</span>,
					];
					return node?.href ? (
						<a {...props} href={node.href} onClick={onLink}>
							{body}
						</a>
					) : (
						<span {...props}>{body}</span>
					);
				})}
		</div>
	);
}
