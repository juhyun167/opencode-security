// Where a flow diagram's nodes and ribbons stand (web/src/sankey.tsx draws them). No imports: the
// tests read this file without the page's code.

export interface SankeyNode {
	key: string;
	name: string;
	/** Where the node's label leads; a label without it is plain text. */
	href?: string;
	/** Shown when the pointer rests on the label. */
	title?: string;
	/** Class that fills the node's bar and the ribbons that start from it (first column only). */
	ink?: string;
}

/** Findings that pass through one node of each column, `keys[c]` naming the node of column c. */
export interface SankeyPath {
	keys: string[];
	n: number;
}

/** The least height the diagram may use; few findings make a lower one, at UNIT for each finding. */
const MIN_ROOM = 240;
const UNIT = 28;
/** A node is never lower than its label's line. */
export const MIN_NODE = 24;
/** Space between the nodes of a column, and so between their ribbons: first column, second, third. */
const GAPS = [16, 14, 12];
export const BAR = 3;

export type Values = Record<string, number>;
export const nodeId = (c: number, key: string) => JSON.stringify(["n", c, key]);
export const bandId = (s: number, k0: string, a: string, b: string) => JSON.stringify(["b", s, k0, a, b]);

/** Heights of one column's nodes, in order, sharing `room`; nodes too small for their label get MIN_NODE. */
function heights(counts: number[], room: number, gap: number, cap: number): { h: number[]; unit: number } {
	const avail = room - gap * Math.max(0, counts.length - 1);
	const small = new Set<number>();
	let unit = 0;
	for (;;) {
		const rest = counts.reduce((n, c, i) => (small.has(i) ? n : n + c), 0);
		unit = rest ? Math.max(0, Math.min(cap, (avail - small.size * MIN_NODE) / rest)) : 0;
		const next = counts.findIndex((c, i) => !small.has(i) && c * unit < MIN_NODE);
		if (next < 0) break;
		small.add(next);
	}
	return { h: counts.map((c, i) => (small.has(i) ? MIN_NODE : c * unit)), unit };
}

/**
 * Where everything stands, as named numbers: "H" is the height; each node has its top and height; each
 * ribbon has the top and height of both ends. Only nodes and ribbons with findings are named.
 *
 * Nodes keep their column's given order for the first column. In the others a node fed from higher up
 * comes first (and, between equals, one fed by more severe findings), so ribbons cross as little as
 * they can; a column after the second then stays grouped under the node of the column before it.
 */
export function layout(columns: SankeyNode[][], paths: SankeyPath[]): Values {
	const live = paths.filter((p) => p.n > 0);
	const count = columns.map((_, c) => {
		const m = new Map<string, number>();
		for (const p of live) m.set(p.keys[c]!, (m.get(p.keys[c]!) ?? 0) + p.n);
		return m;
	});
	const rank: Array<Map<string, number>> = [];
	const order: string[][] = [];
	columns.forEach((nodes, c) => {
		const keys = nodes.map((n) => n.key).filter((k) => count[c]!.has(k));
		if (c > 0) {
			const mean = (k: string, of: number) => {
				let w = 0;
				for (const p of live) if (p.keys[c] === k) w += p.n * rank[of]!.get(p.keys[of]!)!;
				return w / count[c]!.get(k)!;
			};
			const given = new Map(nodes.map((n, i) => [n.key, i]));
			keys.sort((a, b) => mean(a, c - 1) - mean(b, c - 1) || mean(a, 0) - mean(b, 0) || count[c]!.get(b)! - count[c]!.get(a)! || given.get(a)! - given.get(b)!);
		}
		order.push(keys);
		rank.push(new Map(keys.map((k, i) => [k, i])));
	});
	// One scale for every column, so a ribbon is as thick where it leaves as where it arrives.
	const need = (c: number) => order[c]!.length * MIN_NODE + Math.max(0, order[c]!.length - 1) * GAPS[c]!;
	const room = Math.max(MIN_ROOM, ...columns.map((_, c) => need(c)));
	const counts = order.map((keys, c) => keys.map((k) => count[c]!.get(k)!));
	const unit = Math.min(UNIT, ...counts.map((cs, c) => heights(cs, room, GAPS[c]!, UNIT).unit));
	const h = counts.map((cs, c) => heights(cs, room, GAPS[c]!, unit).h);
	const tall = h.map((hs, c) => hs.reduce((n, x) => n + x, 0) + GAPS[c]! * Math.max(0, hs.length - 1));
	const height = Math.max(0, ...tall);
	const out: Values = { H: height };
	const top = new Map<string, number>();
	const size = new Map<string, number>();
	order.forEach((keys, c) => {
		// A shorter column is centered against the tallest.
		let at = (height - tall[c]!) / 2;
		keys.forEach((k, i) => {
			const id = nodeId(c, k);
			out[`${id}\ny`] = at;
			out[`${id}\nh`] = h[c]![i]!;
			top.set(id, at);
			size.set(id, h[c]![i]!);
			at += h[c]![i]! + GAPS[c]!;
		});
	});
	for (let s = 0; s + 1 < columns.length; s++) {
		const bands = new Map<string, { k0: string; a: string; b: string; n: number }>();
		for (const p of live) {
			const id = bandId(s, p.keys[0]!, p.keys[s]!, p.keys[s + 1]!);
			const band = bands.get(id) ?? { k0: p.keys[0]!, a: p.keys[s]!, b: p.keys[s + 1]!, n: 0 };
			band.n += p.n;
			bands.set(id, band);
		}
		const list = [...bands];
		const r0 = rank[0]!;
		// Leaving a node, ribbons stack in the order of where they go; arriving, in the order of where they come from.
		const leave = [...list].sort(([, x], [, y]) => rank[s + 1]!.get(x.b)! - rank[s + 1]!.get(y.b)! || r0.get(x.k0)! - r0.get(y.k0)!);
		const arrive = [...list].sort(([, x], [, y]) => rank[s]!.get(x.a)! - rank[s]!.get(y.a)! || r0.get(x.k0)! - r0.get(y.k0)!);
		const stack = new Map<string, number>();
		const end = (node: string, n: number, c: number, key: string) => {
			const h = (n * size.get(node)!) / count[c]!.get(key)!;
			const y = stack.get(node) ?? top.get(node)!;
			stack.set(node, y + h);
			return [y, h] as const;
		};
		for (const [id, b] of leave) [out[`${id}\ny0`], out[`${id}\nh0`]] = end(nodeId(s, b.a), b.n, s, b.a);
		stack.clear();
		for (const [id, b] of arrive) [out[`${id}\ny1`], out[`${id}\nh1`]] = end(nodeId(s + 1, b.b), b.n, s + 1, b.b);
	}
	return out;
}
