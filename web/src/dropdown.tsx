// Dropdown (docs/web-ui/DESIGN.md §6): a button that opens a list of choices below it. Keyboard as
// for a native select: Enter, Space, or the arrows open it; the arrows, Home, and End move; Enter
// or Space picks; Esc and Tab close; typing a letter jumps to the next choice that starts with it.
import type { ComponentChildren } from "preact";
import { useEffect, useId, useRef, useState } from "preact/hooks";
import { Icon } from "./components.tsx";

export interface Choice<T extends string> {
	value: T;
	label: string;
	/** A quieter second line under the label. */
	detail?: string;
	/** Shown at the right of the label (a status word). */
	aside?: ComponentChildren;
}

export function Dropdown<T extends string>(props: {
	label: string;
	/** Show the label before the button; otherwise it is for screen readers only. */
	showLabel?: boolean;
	value: T;
	choices: Array<Choice<T>>;
	onChange: (value: T) => void;
	size?: "regular" | "small";
	/** What the button says, when it should say more than the chosen label. */
	display?: string;
	/** Which edge of the button the list lines up with. */
	align?: "start" | "end";
}) {
	const { value, choices, onChange } = props;
	const [open, setOpen] = useState(false);
	const [active, setActive] = useState(0);
	const root = useRef<HTMLDivElement>(null);
	const button = useRef<HTMLButtonElement>(null);
	const list = useRef<HTMLUListElement>(null);
	const id = useId();
	// The value may be none of the choices (Activity's worker list while "All" is shown): then nothing
	// is checked, and the keys start from the first choice.
	const found = choices.findIndex((c) => c.value === value);
	const selected = Math.max(0, found);
	const current = choices[selected];

	const show = (at = selected) => {
		setActive(at);
		setOpen(true);
	};
	const close = (focusButton = true) => {
		setOpen(false);
		if (focusButton) button.current?.focus();
	};
	const pick = (i: number) => {
		const c = choices[i];
		if (c && c.value !== value) onChange(c.value);
		close();
	};

	useEffect(() => {
		if (!open) return;
		list.current?.focus();
		const outside = (e: PointerEvent) => {
			if (!root.current?.contains(e.target as Node)) close(false);
		};
		addEventListener("pointerdown", outside, true);
		return () => removeEventListener("pointerdown", outside, true);
	}, [open]);
	useEffect(() => {
		if (open) list.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
	}, [open, active]);

	const onButtonKey = (e: KeyboardEvent) => {
		if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) {
			e.preventDefault();
			e.stopPropagation();
			show(e.key === "ArrowUp" ? Math.max(0, selected - 1) : selected);
		}
	};
	const onListKey = (e: KeyboardEvent) => {
		// Keys typed into the open list are the list's: the page's own keys (1-8, j, k, /) wait.
		if (e.key !== "Tab") e.stopPropagation();
		const last = choices.length - 1;
		let next: number | undefined;
		if (e.key === "ArrowDown") next = Math.min(last, active + 1);
		else if (e.key === "ArrowUp") next = Math.max(0, active - 1);
		else if (e.key === "Home") next = 0;
		else if (e.key === "End") next = last;
		else if (e.key === "Enter" || e.key === " ") {
			e.preventDefault();
			e.stopPropagation();
			return pick(active);
		} else if (e.key === "Escape") {
			e.preventDefault();
			e.stopPropagation();
			return close();
		} else if (e.key === "Tab") return close(false);
		else if (e.key.length === 1 && /\S/.test(e.key)) {
			const k = e.key.toLowerCase();
			const order = [...choices.keys()].map((i) => (active + 1 + i) % choices.length);
			next = order.find((i) => choices[i]!.label.toLowerCase().startsWith(k));
		}
		if (next !== undefined) {
			e.preventDefault();
			e.stopPropagation();
			setActive(next);
		}
	};

	return (
		<div class={`dropdown dropdown--${props.size ?? "regular"}${open ? " dropdown--open" : ""}`} ref={root}>
			<span class={props.showLabel ? "dropdown__label" : "visually-hidden"} id={`${id}-label`}>
				{props.label}
			</span>
			<span class="dropdown__anchor">
			<button
				ref={button}
				type="button"
				class="dropdown__button"
				aria-haspopup="listbox"
				aria-expanded={open}
				aria-labelledby={`${id}-label ${id}-value`}
				onClick={() => (open ? close() : show())}
				onKeyDown={onButtonKey}
			>
				<span id={`${id}-value`} class="dropdown__value">
					{props.display ?? current?.label ?? ""}
				</span>
				<Icon name="chevron" />
			</button>
			{open && (
				<ul
					ref={list}
					class={`dropdown__list dropdown__list--${props.align ?? "start"}`}
					role="listbox"
					tabIndex={-1}
					aria-labelledby={`${id}-label`}
					aria-activedescendant={`${id}-${active}`}
					onKeyDown={onListKey}
				>
					{choices.map((c, i) => (
						<li
							key={c.value}
							id={`${id}-${i}`}
							data-index={i}
							role="option"
							aria-selected={i === found}
							data-tip={c.detail}
							data-tip-clip
							class={`dropdown__option${i === active ? " dropdown__option--active" : ""}`}
							onPointerMove={() => setActive(i)}
							onClick={() => pick(i)}
						>
							<span class="dropdown__check" aria-hidden="true">
								{i === found && <Icon name="check" />}
							</span>
							<span class="dropdown__text">
								<span class="dropdown__main">
									<span>{c.label}</span>
									{c.aside}
								</span>
								{c.detail && <span class="dropdown__detail">{c.detail}</span>}
							</span>
						</li>
					))}
				</ul>
			)}
			</span>
		</div>
	);
}
