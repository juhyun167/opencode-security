// Addresses of the page: /<view>[/<id>][?run=<n>]. Links stay real addresses, so a finding can be
// opened in a new tab (which inherits the tab's access).
import { useEffect, useState } from "preact/hooks";

export const VIEWS = [
	{ slug: "overview", name: "Overview", perRun: true, built: true },
	{ slug: "plan", name: "Plan", perRun: true, built: false },
	{ slug: "intents", name: "Intents", perRun: true, built: false },
	{ slug: "facts", name: "Facts", perRun: true, built: false },
	{ slug: "findings", name: "Findings", perRun: true, built: true },
	{ slug: "components", name: "Components", perRun: false, built: false },
	{ slug: "constraints", name: "Constraints", perRun: true, built: true },
	{ slug: "runs", name: "Runs", perRun: false, built: false },
] as const;
export type ViewSlug = (typeof VIEWS)[number]["slug"];
/** The views the navigation offers, numbered for the keys 1 to n. Views not built yet stay out of it. */
export const NAV = VIEWS.filter((v) => v.built);

export interface Route {
	view: ViewSlug;
	id: number | undefined;
	run: number | undefined;
}

export function parse(loc: Location = location): Route {
	const [, slug, id] = /^\/([a-z]+)?(?:\/(\d+))?\/?$/.exec(loc.pathname) ?? [];
	// An address of a view that is not built yet opens the Overview.
	const view = (NAV.find((v) => v.slug === slug)?.slug ?? "overview") as ViewSlug;
	const run = Number(new URLSearchParams(loc.search).get("run")) || undefined;
	return { view, id: id ? Number(id) : undefined, run };
}

export function href(r: Partial<Route> & { view: ViewSlug }, keepRun = parse().run): string {
	const run = "run" in r ? r.run : keepRun;
	return `/${r.view}${r.id !== undefined ? `/${r.id}` : ""}${run ? `?run=${run}` : ""}`;
}

const listeners = new Set<() => void>();
export function navigate(to: string, replace = false): void {
	if (to === location.pathname + location.search) return;
	if (replace) history.replaceState(null, "", to);
	else history.pushState(null, "", to);
	for (const l of listeners) l();
}
addEventListener("popstate", () => {
	for (const l of listeners) l();
});

export function useRoute(): Route {
	const [route, setRoute] = useState(parse());
	useEffect(() => {
		const l = () => setRoute(parse());
		listeners.add(l);
		return () => listeners.delete(l);
	}, []);
	return route;
}

/** A link that moves inside the page without loading it again. */
export function onLink(e: MouseEvent): void {
	const a = (e.currentTarget as HTMLAnchorElement | null) ?? null;
	if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
	e.preventDefault();
	navigate(a.getAttribute("href")!);
}
