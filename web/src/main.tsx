// Entry of the web UI page (docs/web-ui/DESIGN.md, ARCHITECTURE.md).
import { render } from "preact";
import { useEffect } from "preact/hooks";
import { access, bootstrap, dataVersion, reconnect, startStream, useResource, useStore } from "./client.ts";
import { Callout, EmptyState, Logo } from "./components.tsx";
import { ConstraintsView } from "./constraints.tsx";
import { FindingsView } from "./findings.tsx";
import { OverviewView } from "./overview.tsx";
import { href, NAV, navigate, useRoute, VIEWS } from "./router.ts";
import { Shell } from "./shell.tsx";
import type { Meta, RunStatus, RunSummary } from "./types.ts";

function Gate({ revoked }: { revoked: boolean }) {
	return (
		<div class="gate">
			<span class="gate__logo">
				<Logo />
			</span>
			<h1 class="statement">{revoked ? "This browser no longer has access." : "Open this page with its access link."}</h1>
			<p>
				{revoked
					? "The access key was reset, or this address now serves another directory. "
					: "The web UI shows this directory's review records to those who have its access link. "}
				Run <code>/security-review web</code> in opencode, or <code>ocsec web</code> in a terminal, and open the link once: this browser then opens the address by itself.
			</p>
		</div>
	);
}

function NotBuilt({ name }: { name: string }) {
	return (
		<>
			<h1 class="statement">{name} comes next.</h1>
			<EmptyState>
				The Overview and Findings views are built first; the {name} view follows them. Until then, the control panel in opencode (ctrl+], Run state) shows the run.
			</EmptyState>
		</>
	);
}

function App() {
	const state = useStore(access);
	const route = useRoute();
	const ok = state === "ok";
	const meta = useResource<Meta>(ok ? "/api/meta" : null);
	const runs = useResource<{ runs: RunSummary[] }>(ok && meta.data?.has_records ? "/api/runs" : null);
	const runList = runs.data?.runs ?? [];
	const runId = route.run && runList.some((r) => r.id === route.run) ? route.run : (meta.data?.default_run ?? undefined);
	const status = useResource<RunStatus>(ok && runId ? `/api/runs/${runId}/status` : null);

	useEffect(() => {
		if (ok) startStream();
	}, [ok]);

	// Number keys switch views.
	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if (e.metaKey || e.ctrlKey || e.altKey) return;
			const t = e.target as HTMLElement | null;
			if (t && (t.isContentEditable || /^(INPUT|SELECT|TEXTAREA)$/.test(t.tagName))) return;
			const n = Number(e.key);
			if (Number.isInteger(n) && n >= 1 && n <= NAV.length) {
				e.preventDefault();
				navigate(href({ view: NAV[n - 1]!.slug }));
			}
		};
		addEventListener("keydown", onKey);
		return () => removeEventListener("keydown", onKey);
	}, []);

	if (state !== "ok") return <Gate revoked={state === "revoked"} />;
	const view = VIEWS.find((v) => v.slug === route.view)!;
	let body;
	if (meta.error && !meta.data) body = <Callout tone="error">The web UI could not read this directory's records: {meta.error.message}.</Callout>;
	else if (!meta.data) body = null;
	else if (!meta.data.has_records || meta.data.default_run === null)
		body = (
			<>
				<h1 class="statement">No security review has run in this directory yet.</h1>
				<EmptyState>
					Start one in opencode with <code>/security-review &lt;request&gt;</code>, or with <code>ocsec review &lt;request&gt;</code> in a terminal. Its records appear here as they are written.
				</EmptyState>
			</>
		);
	else if (view.slug === "findings" && runId) body = <FindingsView runId={runId} openId={route.id} cwd={meta.data?.cwd ?? ""} />;
	else if (view.slug === "overview" && runId) body = <OverviewView key={runId} runId={runId} />;
	else if (view.slug === "constraints" && runId) body = <ConstraintsView key={runId} runId={runId} openId={route.id} />;
	else body = <NotBuilt name={view.name} />;

	return (
		<Shell route={route} meta={meta.data} runs={runList} runId={runId} status={status.data}>
			{body}
		</Shell>
	);
}

void bootstrap().then(() => render(<App />, document.getElementById("app")!));

// A new access link opened in a tab that shows the page already changes only the address's hash.
addEventListener("hashchange", () => {
	if (!/^#k=/.test(location.hash)) return;
	void bootstrap().then(() => {
		if (access.get() !== "ok") return;
		dataVersion.set(dataVersion.get() + 1);
		reconnect();
	});
});
