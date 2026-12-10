// The Findings view (docs/web-ui/DESIGN.md §5.3): a statement of where the findings stand, the
// severity distribution that also filters, the list, and the opened finding beside it.
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { type Resource, useResource } from "./client.ts";
import { Callout, EmptyState, Evidence, Icon, Prose, SEVERITY_BAR, SeverityBadge, Statement, type StatementPart, useArrivals, useDelayed } from "./components.tsx";
import { Dropdown } from "./dropdown.tsx";
import { categoryName, hasHangul, localTime, METHOD_NAME, plural, SEVERITY_NAME } from "./format.ts";
import { href, navigate, onLink } from "./router.ts";
import { type FindingDetail, type FindingItem, type FindingList, SEVERITIES, type Severity } from "./types.ts";

type Verification = "all" | "confirmed" | "likely";

/** The view's statement, from the reported findings only (DESIGN.md §1.2): how many, how many serious, how many of those not confirmed. */
export function statement(items: FindingItem[]): StatementPart[] {
	const reported = items.filter((f) => f.state === "reported");
	if (!reported.length) return ["No findings yet"];
	const serious = reported.filter((f) => f.severity === "critical" || f.severity === "high");
	const likely = serious.filter((f) => f.verification_status === "likely").length;
	const head = `${plural(reported.length, "finding")},`;
	if (!serious.length) return [head, "none critical or high"];
	if (!likely) return [head, { hl: `${serious.length} critical or high`, tone: "bad", tail: "," }, serious.length === 1 ? "confirmed" : "all confirmed"];
	const open = likely === serious.length ? (likely === 1 ? "not confirmed" : "none of them confirmed") : `${likely} of them not confirmed`;
	return [head, { hl: `${serious.length} critical or high`, tone: "bad", tail: "," }, { hl: open, tone: "warn" }];
}

function Distribution({ counts, filter, onFilter }: { counts: Record<Severity, number>; filter: Severity | undefined; onFilter: (s: Severity | undefined) => void }) {
	const toggle = (s: Severity) => counts[s] && onFilter(filter === s ? undefined : s);
	return (
		<div class={`dist${filter ? " dist--filtered" : ""}`}>
			<div class="dist__bar" aria-hidden="true">
				{SEVERITIES.map((s) => (
					<button
						key={s}
						type="button"
						tabIndex={-1}
						class={`dist__seg dist__seg--${s}${counts[s] ? "" : " dist__seg--zero"}${filter === s ? " dist__seg--on" : ""}`}
						style={{ "--n": String(counts[s]) }}
						onClick={() => toggle(s)}
					/>
				))}
			</div>
			<div class="dist__legend" role="group" aria-label="Filter by severity">
				{SEVERITIES.map((s) => (
					<button key={s} type="button" class="dist__key" aria-pressed={filter === s} disabled={!counts[s]} onClick={() => toggle(s)}>
						<strong>{counts[s]}</strong>
						{SEVERITY_NAME[s].toLowerCase()}
					</button>
				))}
			</div>
		</div>
	);
}

function stateWords(f: { state: string }, duplicateOf?: number | null): string {
	return f.state === "dismissed" ? "Dismissed" : `Duplicate${duplicateOf ? ` of #${duplicateOf}` : ""}`;
}

/**
 * Findings opened in this browser, per directory and run (DESIGN.md §5.3 "New"): a reported finding
 * not opened yet is marked New until its detail is opened or all are marked read. Only ids are kept,
 * in localStorage; nothing is written to the records.
 */
function useReadMarks(cwd: string, runId: number) {
	const key = `opencode-security.read.v1:${cwd}:${runId}`;
	const load = (): Set<number> => {
		try {
			const v = JSON.parse(localStorage.getItem(key) ?? "[]");
			return new Set(Array.isArray(v) ? v.filter((n) => Number.isInteger(n)) : []);
		} catch {
			return new Set();
		}
	};
	const [read, setRead] = useState(load);
	useEffect(() => setRead(load()), [key]);
	const markRead = (ids: number[]) =>
		setRead((before) => {
			if (ids.every((id) => before.has(id))) return before;
			const next = new Set([...before, ...ids]);
			try {
				localStorage.setItem(key, JSON.stringify([...next]));
			} catch {
				// Storage full or off: the marks last until the page is reloaded.
			}
			return next;
		});
	return { read, markRead };
}

function Row({ f, selected, changed, isNew, arrived }: { f: FindingItem; selected: boolean; changed: boolean; isNew: boolean; arrived: boolean }) {
	const aside = f.state !== "reported";
	const where = f.affected[0];
	return (
		<li class={arrived ? "row-in" : undefined}>
			<a
				class={`frow${aside ? " frow--aside" : ""}${changed ? " frow--changed" : ""}`}
				href={href({ view: "findings", id: f.id })}
				onClick={onLink}
				data-id={f.id}
				aria-selected={selected}
				aria-current={selected ? "true" : undefined}
				style={{ "--bar": SEVERITY_BAR[f.severity] }}
			>
				<span class="frow__sev">
					<SeverityBadge severity={f.severity} aside={aside} />
				</span>
				<span class={`frow__title${hasHangul(f.title) ? " hangul" : ""}`}>
					{f.title}
					{isNew && <span class="frow__new">New</span>}
				</span>
				<span class="frow__id num">#{f.id}</span>
				<span class="frow__meta">
					{where && (
						<span class="frow__where" data-tip={f.affected.map((c) => c.name).join("\n")} data-tip-clip>
							{where.name}
							{f.affected.length > 1 ? ` +${f.affected.length - 1}` : ""}
						</span>
					)}
					{aside ? (
						<span class="tag tag--aside">{stateWords(f)}</span>
					) : (
						<span class={`tag tag--${f.verification_status}`}>{f.verification_status === "confirmed" ? "Confirmed" : "Likely"}</span>
					)}
					{f.disputed_by.length > 0 && <span class="tag tag--disputed">Disputed by fact {f.disputed_by.map((id) => `#${id}`).join(", ")}</span>}
					<span>{categoryName(f.category)}</span>
				</span>
			</a>
		</li>
	);
}

function Section({ title, children }: { title: string; children: preact.ComponentChildren }) {
	return (
		<section class="section">
			<h3 class="section__title">{title}</h3>
			{children}
		</section>
	);
}

function Detail({ id, resource, inList, onClose, titleRef }: { id: number; resource: Resource<FindingDetail>; inList: boolean; onClose: () => void; titleRef: { current: HTMLHeadingElement | null } }) {
	const { data: f, error, loading } = resource;
	const skeleton = useDelayed(loading && !f);
	const bar = f ? SEVERITY_BAR[f.severity] : undefined;
	return (
		<aside class="pane" aria-label={`Finding #${id}`} style={bar ? { "--bar": bar } : undefined}>
			<div class="pane__bar">
				<button type="button" class="btn btn--tertiary btn--small pane__back" onClick={onClose}>
					<Icon name="back" />
					Findings
				</button>
				<span class="num">Finding #{id}</span>
				<button type="button" class="btn btn--tertiary btn--small btn--icon" aria-label="Close" data-tip="Close (Esc)" onClick={onClose}>
					<Icon name="close" />
				</button>
			</div>
			{error && !f ? (
				<div class="pane__body">
					<Callout
						tone="error"
						action={
							<button type="button" class="btn btn--secondary btn--small" onClick={resource.retry}>
								Try again
							</button>
						}
					>
						Finding #{id} could not be loaded: {error.message}.
					</Callout>
				</div>
			) : !f ? (
				skeleton ? (
					<div class="pane__skeleton" aria-busy="true">
						<span class="skeleton skeleton--title" />
						<span class="skeleton" />
						<span class="skeleton" />
						<span class="skeleton" />
					</div>
				) : null
			) : (
				<div class="pane__body">
					{!inList && <Callout tone="warning">This finding is no longer in the list.</Callout>}
					<header>
						<h2 class={`pane__title${hasHangul(f.title) ? " hangul" : ""}`} tabIndex={-1} ref={titleRef}>
							{f.title}
						</h2>
						<div class="pane__class">
							<SeverityBadge severity={f.severity} aside={f.state !== "reported"} />
							<span>{categoryName(f.category)}</span>
							{f.cwe && <span>{f.cwe}</span>}
							<span class={`tag tag--${f.verification.status}`}>
								{f.verification.status === "confirmed" ? "Confirmed" : "Likely"} by {METHOD_NAME[f.verification.method] ?? f.verification.method}
							</span>
						</div>
					</header>
					<dl class="facts">
						{f.affected.length > 0 && (
							<>
								<dt>Affected</dt>
								<dd>
									{f.affected.map((c) => (
										<span key={c.id} class="mono" data-tip={c.kind}>
											{c.locator}
										</span>
									))}
								</dd>
							</>
						)}
						<dt>Origin</dt>
						<dd>
							{[f.from_intent ? `Intent #${f.from_intent}` : "Recorded by the planner", f.proves_goals.length ? `proves goal ${f.proves_goals.map((g) => `#${g}`).join(", ")}` : ""]
								.filter(Boolean)
								.join(", ")}
						</dd>
						{f.triage && (
							<>
								<dt>Set aside</dt>
								<dd>
									{stateWords(f, f.triage.duplicate_of)}
									{f.triage.reason ? `: ${f.triage.reason}` : ""}
								</dd>
							</>
						)}
						{f.disputes.length > 0 && (
							<>
								<dt>Disputed</dt>
								<dd>
									{f.disputes.map((d) => (
										<span key={d.fact_id}>
											Fact #{d.fact_id}
											{d.reason ? `: ${d.reason}` : ""}
										</span>
									))}
								</dd>
							</>
						)}
						<dt>Recorded</dt>
						<dd class="num">{localTime(f.created_at)}</dd>
					</dl>
					<Section title="Description">
						<Prose text={f.description} />
					</Section>
					<Section title="Impact">
						<Prose text={f.impact} />
					</Section>
					<Section title="Evidence">
						<Evidence text={f.evidence} />
					</Section>
					<Section title="Verification">
						<Prose text={f.verification.summary} />
					</Section>
					<Section title="Remediation">
						<Prose text={f.remediation} />
					</Section>
					{(f.references.length > 0 || f.artifact_paths.length > 0) && (
						<div class="pane__foot">
							<dl class="facts">
								{f.references.length > 0 && (
									<>
										<dt>References</dt>
										<dd>
											{f.references.map((r) => (
												<span key={r} class="mono">
													{r}
												</span>
											))}
										</dd>
									</>
								)}
								{f.artifact_paths.length > 0 && (
									<>
										<dt>Artifacts</dt>
										<dd>
											{f.artifact_paths.map((p) => (
												<span key={p} class="mono">
													{p}
												</span>
											))}
										</dd>
									</>
								)}
							</dl>
						</div>
					)}
				</div>
			)}
		</aside>
	);
}

const typing = (t: EventTarget | null) => t instanceof HTMLElement && (t.isContentEditable || /^(INPUT|SELECT|TEXTAREA)$/.test(t.tagName));

export function FindingsView({ runId, openId, cwd }: { runId: number; openId: number | undefined; cwd: string }) {
	const list = useResource<FindingList>(`/api/runs/${runId}/findings`);
	const detail = useResource<FindingDetail>(openId !== undefined ? `/api/runs/${runId}/findings/${openId}` : null);
	// Filters can come with the address (links from the Overview): ?sev=high&ver=likely&q=CWE-639.
	const initial = useMemo(() => new URLSearchParams(location.search), []);
	const [severity, setSeverity] = useState<Severity | undefined>(() => (SEVERITIES.includes(initial.get("sev") as Severity) ? (initial.get("sev") as Severity) : undefined));
	const [q, setQ] = useState(() => initial.get("q") ?? "");
	const [verification, setVerification] = useState<Verification>(() => (["confirmed", "likely"].includes(initial.get("ver") ?? "") ? (initial.get("ver") as Verification) : "all"));
	const [showAside, setShowAside] = useState(false);
	const search = useRef<HTMLInputElement>(null);
	const listRef = useRef<HTMLUListElement>(null);
	const titleRef = useRef<HTMLHeadingElement>(null);
	const skeleton = useDelayed(list.loading && !list.data);

	// Rows added or changed since the last answer are marked once (DESIGN.md §4.5); added rows also
	// open into place.
	const seen = useRef<Map<number, string> | undefined>(undefined);
	const [changed, setChanged] = useState<Set<number>>(new Set());
	const changedTimer = useRef<ReturnType<typeof setTimeout>>();
	useEffect(() => {
		const items = list.data?.findings;
		if (!items) return;
		const before = seen.current;
		seen.current = new Map(items.map((f) => [f.id, f.updated_at]));
		if (!before) return;
		const fresh = new Set(items.filter((f) => before.get(f.id) !== f.updated_at).map((f) => f.id));
		if (!fresh.size) return;
		setChanged(fresh);
		clearTimeout(changedTimer.current);
		changedTimer.current = setTimeout(() => setChanged(new Set()), 1300);
	}, [list.data]);
	useEffect(() => {
		seen.current = undefined;
	}, [runId]);
	useEffect(() => () => clearTimeout(changedTimer.current), []);
	const arrived = useArrivals(
		list.data?.run_id === runId ? list.data.findings.map((f) => f.id) : undefined,
		runId,
	);

	const { read, markRead } = useReadMarks(cwd, runId);
	useEffect(() => {
		if (openId !== undefined && list.data?.findings.some((f) => f.id === openId)) markRead([openId]);
	}, [openId, list.data]);
	const unread = (list.data?.findings ?? []).filter((f) => f.state === "reported" && !read.has(f.id));

	const all = list.data?.findings ?? [];
	const asideCount = all.filter((f) => f.state !== "reported").length;
	const needle = q.trim().toLowerCase();
	const shown = useMemo(
		() =>
			all.filter(
				(f) =>
					(showAside || f.state === "reported") &&
					(!severity || f.severity === severity) &&
					(verification === "all" || f.verification_status === verification) &&
					(!needle || [f.title, f.category, f.cwe ?? "", `#${f.id}`, ...f.affected.map((c) => c.name)].some((s) => s.toLowerCase().includes(needle))),
			),
		[all, showAside, severity, verification, needle],
	);
	const filtered = !!severity || verification !== "all" || !!needle;
	const clear = () => {
		setSeverity(undefined);
		setVerification("all");
		setQ("");
	};

	// Opening a finding moves focus to its title; closing returns it to the row.
	const lastOpen = useRef<number | undefined>(undefined);
	useEffect(() => {
		if (openId !== undefined && detail.data?.id === openId && lastOpen.current !== openId) {
			lastOpen.current = openId;
			titleRef.current?.focus({ preventScroll: true });
		}
		if (openId === undefined && lastOpen.current !== undefined) {
			listRef.current?.querySelector<HTMLElement>(`[data-id="${lastOpen.current}"]`)?.focus();
			lastOpen.current = undefined;
		}
	}, [openId, detail.data]);

	const close = () => navigate(href({ view: "findings" }));
	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if (e.metaKey || e.ctrlKey || e.altKey) return;
			if (e.key === "Escape") {
				if (typing(e.target)) return (e.target as HTMLElement).blur();
				if (openId !== undefined) {
					e.preventDefault();
					close();
				}
				return;
			}
			if (typing(e.target)) return;
			if (e.key === "/") {
				e.preventDefault();
				search.current?.focus();
				return;
			}
			const down = e.key === "j" || e.key === "ArrowDown";
			const up = e.key === "k" || e.key === "ArrowUp";
			if (!down && !up) return;
			const rows = [...(listRef.current?.querySelectorAll<HTMLElement>(".frow") ?? [])];
			if (!rows.length) return;
			e.preventDefault();
			const focused = rows.indexOf(document.activeElement as HTMLElement);
			const from = focused >= 0 ? focused : rows.findIndex((r) => Number(r.dataset.id) === openId);
			const next = rows[Math.max(0, Math.min(rows.length - 1, from < 0 ? 0 : from + (down ? 1 : -1)))]!;
			next.focus();
			next.scrollIntoView({ block: "nearest" });
		};
		addEventListener("keydown", onKey);
		return () => removeEventListener("keydown", onKey);
	}, [openId]);

	if (list.error && !list.data)
		return (
			<Callout
				tone="error"
				action={
					<button type="button" class="btn btn--secondary btn--small" onClick={list.retry}>
						Try again
					</button>
				}
			>
				The findings could not be loaded: {list.error.message}.
			</Callout>
		);
	if (!list.data)
		return skeleton ? (
			<div class="findings__head" aria-busy="true">
				<span class="skeleton skeleton--title" />
				<span class="skeleton" />
			</div>
		) : null;

	const counts = list.data.severity;
	const open = openId !== undefined;
	return (
		<div class={`findings${open ? " findings--open" : ""}`}>
			<div class="findings__head">
				<Statement parts={statement(all)} />
				{all.some((f) => f.state === "reported") && <Distribution counts={counts} filter={severity} onFilter={setSeverity} />}
				{all.length > 0 && (
					<div class="filters">
						<label class="field">
							<Icon name="search" />
							<span class="visually-hidden">Search findings</span>
							<input
								ref={search}
								class="input"
								type="search"
								placeholder="Search findings"
								value={q}
								onInput={(e) => setQ((e.currentTarget as HTMLInputElement).value)}
								aria-keyshortcuts="/"
							/>
						</label>
						<Dropdown
							label="Verification"
							showLabel
							value={verification}
							choices={[
								{ value: "all", label: "All" },
								{ value: "confirmed", label: "Confirmed", detail: "Reproduced or read in the source" },
								{ value: "likely", label: "Likely", detail: "Not confirmed yet" },
							]}
							onChange={setVerification}
						/>
						{asideCount > 0 && (
							<label class="check">
								<input type="checkbox" checked={showAside} onChange={(e) => setShowAside((e.currentTarget as HTMLInputElement).checked)} />
								Show {asideCount} dismissed or duplicate
							</label>
						)}
						{(filtered || unread.length > 0) && (
							<span class="filters__end">
								{filtered && (
									<button type="button" class="btn btn--tertiary btn--small" onClick={clear}>
										Clear filters
									</button>
								)}
								{unread.length > 0 && (
									<button type="button" class="btn btn--tertiary btn--small" onClick={() => markRead(unread.map((f) => f.id))}>
										Mark {unread.length} new as read
									</button>
								)}
							</span>
						)}
					</div>
				)}
			</div>
			{all.length === 0 ? (
				<EmptyState>Workers report findings as they confirm a weakness. They appear here as soon as they are recorded.</EmptyState>
			) : (
				<div class={`findings__body${open ? " findings__body--open" : ""}`}>
					<div>
						{shown.length === 0 ? (
							<EmptyState
								action={
									filtered ? (
										<button type="button" class="btn btn--secondary" onClick={clear}>
											Clear filters
										</button>
									) : undefined
								}
							>
								{filtered ? "No finding matches these filters." : "Every finding of this run was dismissed or marked as a duplicate."}
							</EmptyState>
						) : (
							<ul class="flist" ref={listRef} aria-label="Findings">
								{shown.map((f) => (
									<Row key={f.id} f={f} selected={f.id === openId} changed={changed.has(f.id)} isNew={f.state === "reported" && !read.has(f.id)} arrived={arrived.has(f.id)} />
								))}
							</ul>
						)}
					</div>
					{open && <Detail id={openId} resource={detail} inList={shown.some((f) => f.id === openId)} onClose={close} titleRef={titleRef} />}
				</div>
			)}
		</div>
	);
}
