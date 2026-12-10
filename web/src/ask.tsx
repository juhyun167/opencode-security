// The question window (docs/web-ui/DESIGN.md §7): every request that waits for the user, in one
// panel. The same question is open in opencode (the terminal UI, ocsec, or opencode's form); the
// first answer, from either place, is the answer.
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { HttpError, postJson } from "./client.ts";
import { Icon } from "./components.tsx";
import { RuleText } from "./constraints.tsx";
import { clock, duration, plural } from "./format.ts";
import type { Ask, AskRule } from "./types.ts";

/** How long "answered in opencode" stays before the window closes by itself. */
const DONE_SHOWN_MS = 2600;
/** An automatic answer comes with its reason: longer to read. */
const AUTO_DONE_SHOWN_MS = 9000;

/**
 * Which question the window shows. A waiting question opens by itself, one at a time, in the order
 * asked. Closing the window answers nothing: the top bar then has a button that opens it again.
 */
export function useAskWindow(asks: Ask[]): { open: Ask | undefined; pending: Ask[]; show: (id: number) => void; close: () => void; next: () => void; sent: (id: number) => void } {
	const [openId, setOpenId] = useState<number | undefined>(undefined);
	const closed = useRef(new Set<number>());
	// Answered on this page: over at once, without waiting for the next data to say so.
	const [mine, setMine] = useState<ReadonlySet<number>>(new Set());
	const pending = asks.filter((a) => a.state === "pending" && !mine.has(a.id));
	const current = openId === undefined ? undefined : asks.find((a) => a.id === openId);
	// Gone without an answer (cancelled in opencode), or answered here: nothing left to show.
	const over = openId !== undefined && (!current || mine.has(current.id));
	const next = pending.find((a) => !closed.current.has(a.id));
	useEffect(() => {
		if (over) setOpenId(undefined);
		else if (openId === undefined && next) setOpenId(next.id);
	}, [over, openId, next?.id]);
	return {
		open: over ? undefined : current,
		pending,
		// Opened from the top bar: the user is answering again, so what waits after it opens too.
		show: (id) => {
			closed.current.clear();
			setOpenId(id);
		},
		// "Later" is said for everything that waits now; only a question that arrives afterwards opens by itself.
		close: () => {
			for (const a of pending) closed.current.add(a.id);
			if (openId !== undefined) closed.current.add(openId);
			setOpenId(undefined);
		},
		// The open question was answered elsewhere and said so: on to what waits next.
		next: () => setOpenId(undefined),
		sent: (id) => setMine((m) => new Set(m).add(id)),
	};
}

function Rules({ rules }: { rules: AskRule[] }) {
	return (
		<div class="ask__box">
			<ul class="krules">
				{rules.map((r, i) => (
					<li key={i} class={`krule${r.change === "removed" ? " krule--gone" : ""}${r.off ? " krule--off" : ""}`}>
						<span class={`keffect keffect--${r.effect}`}>{r.effect === "allow" ? "Allow" : "Deny"}</span>
						<span class="ktext">
							<RuleText r={r} />
							{r.off && <span class="koff">Off</span>}
						</span>
						{r.change && <span class="khits">{r.change}</span>}
						{r.note && <span class="kmeta">{r.note}</span>}
					</li>
				))}
			</ul>
		</div>
	);
}

/** Where an answer came from, as the window says it. */
function answeredWhere(via: string | null): string {
	return via === "auto" ? "automatically" : via === "web" ? "in another window" : via === "cli" ? "in the terminal (ocsec)" : "in opencode";
}

/** Buttons side by side: what cannot be undone first, the affirmative one last. */
function rowOrder(ask: Ask): number[] {
	const rest = ask.choices.map((_, i) => i).filter((i) => i !== ask.primary);
	return [...rest.filter((i) => ask.choices[i]!.tone === "danger"), ...rest.filter((i) => ask.choices[i]!.tone !== "danger").reverse(), ask.primary];
}

export function AskWindow({ ask, waiting, now, onClose, onNext, onSent }: { ask: Ask; waiting: number; now: number; onClose: () => void; onNext: () => void; onSent: (id: number) => void }) {
	const [typing, setTyping] = useState(false);
	const [text, setText] = useState("");
	const [sending, setSending] = useState(false);
	const [error, setError] = useState<string | undefined>(undefined);
	const [whole, setWhole] = useState(false);
	const [more, setMore] = useState(false);
	const panel = useRef<HTMLDivElement>(null);
	const body = useRef<HTMLDivElement>(null);
	const input = useRef<HTMLInputElement>(null);
	const done = ask.state === "answered";
	const fb = ask.feedback;

	useEffect(() => {
		if (typing) input.current?.focus();
		else panel.current?.focus();
	}, [typing]);
	// Answered elsewhere while it was open here: say so, then close.
	useEffect(() => {
		if (!done) return;
		const t = setTimeout(onNext, ask.via === "auto" ? AUTO_DONE_SHOWN_MS : DONE_SHOWN_MS);
		return () => clearTimeout(t);
	}, [done]);
	const measure = () => {
		const el = body.current;
		setMore(!!el && el.scrollHeight - el.scrollTop - el.clientHeight > 8);
	};
	useLayoutEffect(measure);

	const send = async (choice: number, feedback?: string) => {
		setSending(true);
		setError(undefined);
		try {
			await postJson(`/api/asks/${ask.id}/answer`, { choice, ...(feedback !== undefined ? { feedback } : {}) });
			onSent(ask.id);
		} catch (e) {
			// Answered in opencode a moment earlier: the next data says so, and the window follows it.
			if (!(e instanceof HttpError && e.status === 409)) setError((e as Error).message);
			setSending(false);
		}
	};
	const choose = (i: number) => {
		if (fb?.choice === i) setTyping(true);
		else void send(i);
	};
	const reply = () => {
		if (fb && (text.trim() || !fb.required)) void send(fb.choice, text.trim());
	};
	// Esc leaves the typed answer first, then the window. Heard on the document: focus may be outside the panel.
	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if (e.key !== "Escape") return;
			e.stopPropagation();
			if (typing) setTyping(false);
			else onClose();
		};
		document.addEventListener("keydown", onKey, true);
		return () => document.removeEventListener("keydown", onKey, true);
	}, [typing]);

	// Auto mode: instead of how long it has waited, how long until it is answered without the user.
	const left = ask.auto_at ? Math.max(0, Math.ceil((Date.parse(ask.auto_at) - now) / 1000)) : undefined;
	const auto = left === undefined ? undefined : left > 0 ? `answered automatically in ${left} s` : "being answered automatically";
	const place = ask.step ? `${ask.step[0]} of ${ask.step[1]}` : waiting > 1 ? `${plural(waiting - 1, "more question")} waiting` : "";
	const has = !!(ask.text || ask.facts || ask.rules || ask.advisories || ask.warnings || ask.note);
	const label = (i: number) => ask.choices[i]!.label;
	return (
		<div class="ask-layer" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
			<div class={`ask${ask.rules ? " ask--wide" : ""}`} role="dialog" aria-modal="true" aria-labelledby="ask-title" tabIndex={-1} ref={panel}>
				<div class="ask__head">
					<div class="ask__meta">
						<span>
							{ask.run_id ? `Run ${ask.run_id} · ` : ""}
							{ask.who}
							{!done && <span class={`num${auto ? " ask__auto" : ""}`}> · {auto ?? duration(ask.at, null, now)}</span>}
						</span>
						{place && <span class="num">{place}</span>}
						{!done && (
							<button type="button" class="btn btn--tertiary btn--small btn--icon" aria-label="Answer later" data-tip="Answer later (Esc)" onClick={onClose}>
								<Icon name="close" />
							</button>
						)}
					</div>
					<h2 class="ask__title" id="ask-title">
						{ask.title}
					</h2>
					{ask.lead && <p class="ask__lead">{ask.lead}</p>}
				</div>
				{has && (
					<div class={`ask__body${more ? " ask__body--more" : ""}`} ref={body} onScroll={measure}>
						{ask.text && <p class="ask__text">{ask.text}</p>}
						{ask.facts && (
							<dl class="facts">
								{ask.facts.flatMap(([k, v], i) => [<dt key={`k${i}`}>{k}</dt>, <dd key={`v${i}`}>{v}</dd>])}
							</dl>
						)}
						{ask.rules && <Rules rules={whole && ask.all_rules ? ask.all_rules : ask.rules} />}
						{ask.all_rules && (
							<p>
								<button type="button" class="ask__link" onClick={() => setWhole(!whole)}>
									{whole ? "Show only what changes" : `Show all ${plural(ask.all_rules.length, "rule")}`}
								</button>
							</p>
						)}
						{ask.advisories && (
							<div>
								<p class="ask__label">Advisories (not enforced)</p>
								<ul class="ask__items">
									{ask.advisories.map((a) => (
										<li key={a}>{a}</li>
									))}
								</ul>
							</div>
						)}
						{ask.warnings?.map((w) => (
							<p key={w} class="ask__note ask__note--warn">
								{w}
							</p>
						))}
						{ask.note && <p class="ask__note">{ask.note}</p>}
					</div>
				)}
				{done ? (
					<div class="ask__actions">
						<span class="ask__done">
							Answered {answeredWhere(ask.via)}
							{ask.answered_at ? ` at ${clock(new Date(ask.answered_at))}` : ""}
							{ask.answer?.label ? `: ${ask.answer.label}` : ""}
							{ask.via === "auto" && ask.answer?.reason ? `. ${ask.answer.reason}` : ""}
						</span>
						<button type="button" class="btn btn--tertiary" onClick={onNext}>
							Close
						</button>
					</div>
				) : typing && fb ? (
					<form
						class="ask__actions"
						onSubmit={(e) => {
							e.preventDefault();
							reply();
						}}
					>
						<div class="ask__reply">
							<input ref={input} value={text} maxLength={2000} placeholder={fb.prompt} aria-label={fb.prompt} onInput={(e) => setText((e.target as HTMLInputElement).value)} />
							<button type="button" class="btn btn--tertiary" onClick={() => setTyping(false)}>
								Back
							</button>
							<button type="submit" class="btn btn--secondary" disabled={sending || (fb.required && !text.trim())}>
								{fb.required ? "Send" : label(fb.choice)}
							</button>
						</div>
					</form>
				) : ask.stack ? (
					<div class="ask__actions ask__actions--stack">
						{ask.choices.map((c, i) => (
							<button key={i} type="button" class={`ask-opt${c.tone ? ` ask-opt--${c.tone}` : ""}`} disabled={sending} onClick={() => choose(i)}>
								<strong>{c.label}</strong>
								{c.description && <small>{c.description}</small>}
							</button>
						))}
					</div>
				) : (
					<div class={`ask__actions${ask.choices.length > 2 ? " ask__actions--apart" : ""}`}>
						{rowOrder(ask).map((i) => (
							<button
								key={i}
								type="button"
								class={`btn ${ask.choices[i]!.tone === "danger" ? "btn--stop" : i === ask.primary ? "btn--secondary" : "btn--tertiary"}`}
								disabled={sending}
								onClick={() => choose(i)}
							>
								{label(i)}
							</button>
						))}
					</div>
				)}
				{error && (
					<p class="ask__note ask__note--error ask__note--foot" role="alert">
						The answer was not taken: {error}
					</p>
				)}
			</div>
		</div>
	);
}
