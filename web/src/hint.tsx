// Hints on hover (docs/web-ui/DESIGN.md §6): one small card of the page's own, for every element that
// carries data-tip. The browser's own title tooltips are not used: they come late, cannot be styled,
// and do not look like the page.
//   data-tip="text"        shown on hover and on keyboard focus
//   data-tip-clip          shown only while the element's own text is cut off (a long name with "…")
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";

const SHOW_AFTER_MS = 350;
const GAP = 8;

interface Shown {
	text: string;
	/** The element's box; for shapes of a chart, the pointer. */
	box: { left: number; right: number; top: number; bottom: number };
}

function tipOf(target: EventTarget | null): Element | undefined {
	const el = target instanceof Element ? target.closest("[data-tip]") : null;
	if (!el) return undefined;
	const text = el.getAttribute("data-tip");
	if (!text) return undefined;
	if (el.hasAttribute("data-tip-clip") && el instanceof HTMLElement && el.scrollWidth <= el.clientWidth + 1) return undefined;
	return el;
}

/** Mounted once, in the shell. */
export function Hints() {
	const [shown, setShown] = useState<Shown | undefined>(undefined);
	const card = useRef<HTMLDivElement>(null);
	useEffect(() => {
		let timer: ReturnType<typeof setTimeout> | undefined;
		let over: Element | undefined;
		let point = { x: 0, y: 0 };
		const hide = () => {
			if (timer) clearTimeout(timer);
			timer = undefined;
			over = undefined;
			setShown(undefined);
		};
		const show = (el: Element, now: boolean) => {
			if (el === over) return;
			hide();
			over = el;
			const open = () => {
				if (!el.isConnected) return;
				const text = el.getAttribute("data-tip") ?? "";
				// A shape of a chart can span the whole card: the hint keeps to the pointer.
				const chart = el instanceof SVGElement;
				const r = el.getBoundingClientRect();
				setShown({ text, box: chart ? { left: point.x, right: point.x, top: point.y - 6, bottom: point.y + 14 } : { left: r.left, right: r.right, top: r.top, bottom: r.bottom } });
			};
			if (now) open();
			else timer = setTimeout(open, SHOW_AFTER_MS);
		};
		const onOver = (e: MouseEvent) => {
			point = { x: e.clientX, y: e.clientY };
			const el = tipOf(e.target);
			if (el) show(el, false);
			else if (over) hide();
		};
		const onMove = (e: MouseEvent) => {
			point = { x: e.clientX, y: e.clientY };
		};
		const onFocus = (e: FocusEvent) => {
			const el = tipOf(e.target);
			// Only focus that came from the keyboard: a click already says what was meant.
			if (el && el instanceof HTMLElement && el.matches(":focus-visible")) show(el, true);
		};
		document.addEventListener("mouseover", onOver);
		document.addEventListener("mousemove", onMove, { passive: true });
		document.addEventListener("focusin", onFocus);
		document.addEventListener("focusout", hide);
		document.addEventListener("mousedown", hide, true);
		document.addEventListener("keydown", hide, true);
		document.addEventListener("scroll", hide, true);
		document.documentElement.addEventListener("mouseleave", hide);
		return () => {
			hide();
			document.removeEventListener("mouseover", onOver);
			document.removeEventListener("mousemove", onMove);
			document.removeEventListener("focusin", onFocus);
			document.removeEventListener("focusout", hide);
			document.removeEventListener("mousedown", hide, true);
			document.removeEventListener("keydown", hide, true);
			document.removeEventListener("scroll", hide, true);
			document.documentElement.removeEventListener("mouseleave", hide);
		};
	}, []);
	// Under the element, centered on it; above when there is no room below; never outside the window.
	useLayoutEffect(() => {
		const el = card.current;
		if (!el || !shown) return;
		const { offsetWidth: w, offsetHeight: h } = el;
		const { box } = shown;
		const x = Math.min(Math.max(GAP, (box.left + box.right) / 2 - w / 2), innerWidth - w - GAP);
		const below = box.bottom + GAP;
		const y = below + h + GAP <= innerHeight ? below : Math.max(GAP, box.top - GAP - h);
		el.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
		el.style.visibility = "visible";
	}, [shown]);
	if (!shown) return null;
	return (
		<div class="hint" ref={card} role="tooltip" style="visibility: hidden">
			{shown.text}
		</div>
	);
}
