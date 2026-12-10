// Shared components (docs/web-ui/DESIGN.md §6). No record text is ever put into the page as HTML.
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { SEVERITY_NAME } from "./format.ts";
import { codeSpans, fences, type Lang, langOfInfo, sniff, tokens } from "./highlight.ts";
import type { Severity } from "./types.ts";

// OpenCode Security logo: the lockup of opencode.ai's products (Console, Status), which is the OpenCode
// mark followed by the product's name in OpenMono Bold capitals (.logo in components.css).
function Mark({ label }: { label?: string }) {
	return (
		<svg class="logo__mark" viewBox="0 0 240 300" width="22" height="27.5" fill="none" role={label ? "img" : undefined} aria-label={label} aria-hidden={label ? undefined : "true"}>
			<path fill="var(--logo-inner)" d="M180 240H60V120H180V240Z" />
			<path fill="var(--logo-code)" d="M180 60H60V240H180V60ZM240 300H0V0H240V300Z" />
		</svg>
	);
}

export function Logo({ markOnly = false }: { markOnly?: boolean }) {
	return markOnly ? (
		<Mark label="OpenCode Security" />
	) : (
		<span class="logo" role="img" aria-label="OpenCode Security">
			<Mark />
			<span class="logo__name">Security</span>
		</span>
	);
}

// Icons for actions only (DESIGN.md §6.4): drawn on a 16 px grid with a 1.5 px stroke.
const ICONS = {
	search: "M7 12.5a5.5 5.5 0 1 0 0-11 5.5 5.5 0 0 0 0 11ZM11 11l3.5 3.5",
	close: "M4 4l8 8M12 4l-8 8",
	back: "M10 3.5 5.5 8l4.5 4.5",
	chevron: "M4.5 6.5 8 10l3.5-3.5",
	copy: "M5.5 5.5V3.5a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-2M3.5 5.5h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1Z",
	menu: "M2.5 4.5h11M2.5 8h11M2.5 11.5h11",
	up: "M4.5 9.5 8 6l3.5 3.5",
	down: "M4.5 6.5 8 10l3.5-3.5",
	check: "M3.5 8.5 6.5 11.5 12.5 4.5",
} as const;

export function Icon({ name, label }: { name: keyof typeof ICONS; label?: string }) {
	return (
		<svg class="icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden={label ? undefined : "true"} role={label ? "img" : undefined} aria-label={label}>
			<path d={ICONS[name]} />
		</svg>
	);
}

export function SeverityBadge({ severity, aside = false }: { severity: Severity; aside?: boolean }) {
	return <span class={`sev sev--${aside ? "aside" : severity}`}>{SEVERITY_NAME[severity]}</span>;
}

export const SEVERITY_BAR: Record<Severity, string> = { critical: "var(--red)", high: "var(--red)", medium: "var(--yellow)", low: "var(--line-control)", info: "var(--line)" };

/** Text with its `code` spans as elements (highlight.ts codeSpans); `plain` renders the text between them. */
export function Inline({ text, plain }: { text: string; plain?: (text: string, key: number) => ComponentChildren }) {
	return <>{codeSpans(text).map((s, i) => (typeof s === "string" ? (plain ? plain(s, i) : s) : <code key={i}>{s.code}</code>))}</>;
}

/** A record's text: paragraphs, fenced blocks (```) as code, and `code` spans. Nothing else is interpreted. */
export function Prose({ text }: { text: string }) {
	return (
		<div class="prose">
			{fences(text).flatMap((p, i) =>
				p.code
					? [<FencedBlock key={i} text={p.text} info={p.info} />]
					: p.text
							.split(/\n\s*\n/)
							.map((para) => para.trim())
							.filter(Boolean)
							.map((para, j) => (
								<p key={`${i}.${j}`}>
									<Inline text={para} />
								</p>
							)),
			)}
		</div>
	);
}

const CODE_LINE = /^(\$ |> |curl\b|wget\b|http\b|nc\b|ssh\b|(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \S|HTTP\/\d|[{[<]|[A-Za-z-]+: \S|\s{2,}\S|.*\s(=>|->)\s)/;

/** Evidence without fences is shown as code when it reads like commands, requests, or responses. */
export function Evidence({ text }: { text: string }) {
	if (text.includes("```")) return <Prose text={text} />;
	const lines = text.split("\n").filter((l) => l.trim());
	const codeLike = lines.filter((l) => CODE_LINE.test(l)).length;
	return codeLike && codeLike * 2 >= lines.length ? <CodeBlock text={text.trim()} /> : <Prose text={text} />;
}

/**
 * The text as elements, colored when its language is given or can be told (from the kinds allowed);
 * otherwise the text itself. lang null: never colored.
 */
export function Highlight({ text, lang, kinds }: { text: string; lang?: Lang | null; kinds?: readonly Lang[] }): preact.JSX.Element {
	const l = lang === null ? undefined : (lang ?? sniff(text, kinds));
	if (!l) return <>{text}</>;
	return (
		<>
			{tokens(text, l).map((p, i) => (typeof p === "string" ? p : <span key={i} class={`hl-${p.kind}`}>{p.text}</span>))}
		</>
	);
}

/**
 * A fenced block: "```json" names the language; any other words after the fence ("```acceptance
 * report (intent #15)") are the block's label, and the language is told from the code.
 */
export function FencedBlock({ text, info }: { text: string; info: string }) {
	const lang = langOfInfo(info);
	return <CodeBlock text={text} lang={lang} label={info || undefined} />;
}

/** Code with quiet colors (highlight.tsx), an optional label above it, and a Copy button. */
export function CodeBlock({ text, lang, label }: { text: string; lang?: Lang; label?: string }) {
	const [state, setState] = useState<"copied" | "failed" | undefined>();
	useEffect(() => {
		if (!state) return;
		const t = setTimeout(() => setState(undefined), 2000);
		return () => clearTimeout(t);
	}, [state]);
	const copy = () =>
		navigator.clipboard.writeText(text).then(
			() => setState("copied"),
			() => setState("failed"),
		);
	return (
		<figure class={`code${label ? " code--labeled" : ""}`}>
			{label && <figcaption class="code__label">{label}</figcaption>}
			<pre class="mono">
				<Highlight text={text} lang={lang} />
			</pre>
			<button type="button" class="btn btn--secondary btn--small code__copy" data-state={state} onClick={copy}>
				{state === "copied" ? "Copied" : state === "failed" ? "Copy failed" : "Copy"}
			</button>
		</figure>
	);
}

export function Callout({ tone = "info", children, action }: { tone?: "info" | "warning" | "error"; children: ComponentChildren; action?: ComponentChildren }) {
	return (
		<div class={`callout callout--${tone}`} role={tone === "error" ? "alert" : undefined}>
			<p>{children}</p>
			{action}
		</div>
	);
}

export function EmptyState({ children, action }: { children: ComponentChildren; action?: ComponentChildren }) {
	return (
		<div class="empty">
			<p>{children}</p>
			{action}
		</div>
	);
}

/** True once `on` has stayed true for `ms`: loading placeholders appear only for slow answers. */
export function useDelayed(on: boolean, ms = 150): boolean {
	const [shown, setShown] = useState(false);
	useEffect(() => {
		if (!on) return setShown(false);
		const t = setTimeout(() => setShown(true), ms);
		return () => clearTimeout(t);
	}, [on, ms]);
	return on && shown;
}

/**
 * Items that arrived with the latest answer (DESIGN.md §4.5): their ids, for `ms`, so they can be
 * shown coming in. Nothing counts as arrived on the first answer or when `scope` (the run) changes.
 */
export function useArrivals(ids: readonly number[] | undefined, scope: unknown, ms = 1300): ReadonlySet<number> {
	const seen = useRef<{ scope: unknown; ids: Set<number> } | undefined>(undefined);
	const [arrived, setArrived] = useState<ReadonlySet<number>>(NONE);
	const timer = useRef<ReturnType<typeof setTimeout>>();
	const key = ids?.join(",");
	useEffect(() => {
		if (!ids) return;
		const before = seen.current;
		seen.current = { scope, ids: new Set(ids) };
		if (!before || before.scope !== scope) return setArrived(NONE);
		const fresh = new Set(ids.filter((id) => !before.ids.has(id)));
		if (!fresh.size) return;
		setArrived(fresh);
		clearTimeout(timer.current);
		timer.current = setTimeout(() => setArrived(NONE), ms);
	}, [key, scope]);
	useEffect(() => () => clearTimeout(timer.current), []);
	return arrived;
}

/** Keys whose count went up with the latest answer, for `ms`: a count that grows is lit briefly. */
export function useRises(counts: Readonly<Record<string, number>>, scope: unknown, ms = 1300): ReadonlySet<string> {
	const last = useRef<{ scope: unknown; counts: Record<string, number> } | undefined>(undefined);
	const [risen, setRisen] = useState<ReadonlySet<string>>(NONE_KEYS);
	const timer = useRef<ReturnType<typeof setTimeout>>();
	const key = Object.entries(counts)
		.map(([k, v]) => `${k}=${v}`)
		.join(",");
	useEffect(() => {
		const before = last.current;
		last.current = { scope, counts: { ...counts } };
		if (!before || before.scope !== scope) return;
		const up = new Set(Object.keys(counts).filter((k) => counts[k]! > (before.counts[k] ?? 0)));
		if (!up.size) return;
		setRisen(up);
		clearTimeout(timer.current);
		timer.current = setTimeout(() => setRisen(NONE_KEYS), ms);
	}, [key, scope]);
	useEffect(() => () => clearTimeout(timer.current), []);
	return risen;
}

const NONE: ReadonlySet<number> = new Set();
const NONE_KEYS: ReadonlySet<string> = new Set();

/**
 * Re-render every `ms` (a second by default), for elapsed times. Only the component that shows the
 * time should call it: everything it renders is rendered again on each tick.
 */
export function useTick(on = true, ms = 1000): number {
	const [now, setNow] = useState(Date.now());
	useEffect(() => {
		if (!on) return;
		setNow(Date.now());
		const t = setInterval(() => setNow(Date.now()), ms);
		return () => clearInterval(t);
	}, [on, ms]);
	return now;
}

/**
 * A part of a view's statement: plain text, or a phrase on the tint of what it means (red: serious or
 * refused, amber: not established). `tail` is punctuation kept outside the highlight.
 */
export type StatementPart = string | { hl: string; tone: "bad" | "warn"; tail?: string };

/**
 * The view's statement (docs/web-ui/DESIGN.md §1.2). Each part keeps to one line when it fits, so a
 * long statement breaks between its clauses rather than inside one.
 */
export function Statement({ parts }: { parts: StatementPart[] }) {
	return (
		<h1 class="statement">
			{parts.map((p, i) => [
				i ? " " : null,
				<span key={i} class="statement__part">
					{typeof p === "string" ? (
						p
					) : (
						<>
							<mark class={`statement__hl statement__hl--${p.tone}`}>{p.hl}</mark>
							{p.tail}
						</>
					)}
				</span>,
			])}
		</h1>
	);
}

/** Plain text of a statement, for titles and tests. */
export function statementText(parts: StatementPart[]): string {
	return parts.map((p) => (typeof p === "string" ? p : `${p.hl}${p.tail ?? ""}`)).join(" ");
}

/**
 * The ten frames of the braille spinner (⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏) side by side, 10 x 14 each, as one path: the raised
 * dots of each braille cell, drawn, so every system shows the same crisp cell.
 */
const SPIN_PATH = "M0.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M0.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M5.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M10.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M15.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M15.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M20.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M25.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M25.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M25.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M35.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M35.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M35.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M40.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M45.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M45.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M45.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M50.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M55.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M55.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M60.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M60.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M65.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M70.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M70.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M70.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M75.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M80.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M80.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M80.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M90.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M90.95 7a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M90.95 11.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0M95.95 2.5a1.55 1.55 0 1 0 3.1 0a1.55 1.55 0 1 0 -3.1 0";

/**
 * "In progress" everywhere in the UI (DESIGN.md §2.3): a braille spinner. The frames sit side by side in
 * one drawing that moves one cell per step behind a window one cell wide; three elements however long
 * the page. With a title it is announced; without one it is decoration.
 */
export function Spinner({ title, class: cls }: { title?: string; class?: string }) {
	return (
		<span class={`spin${cls ? ` ${cls}` : ""}`} data-tip={title} role={title ? "img" : undefined} aria-label={title} aria-hidden={title ? undefined : "true"}>
			<svg class="spin__strip" viewBox="0 0 100 14" aria-hidden="true">
				<path d={SPIN_PATH} />
			</svg>
		</span>
	);
}

const LIVE_STATES = new Set(["run:active", "run:scoping", "intent:running"]);

/** A run's or an intent's state as a word; while it is in progress, the spinner leads it. */
export function StatusTag({ kind, status, label }: { kind: "run" | "intent"; status: string; label: string }) {
	const live = LIVE_STATES.has(`${kind}:${status}`);
	return (
		<span class={`tag tag--${kind}-${status}${live ? " tag--live" : ""}`}>
			{live && <Spinner />}
			{label}
		</span>
	);
}
