// Repairs and checks of what a model sends as tool input, before anything is stored (docs/DESIGN.md §23).
//  - restoreEscapes: some models write "\uc810\uac80" (the characters backslash, u, four hex digits)
//    where they mean the text itself; the record and every screen would show the escape.
//  - leakedFields: some models end a long string with "</description>" and write the next fields as
//    markup inside the same string, so those fields are missing and the text carries the markup.

const CODE_OR_ESCAPES = /((`+)[\s\S]*?\2)|((?:\\u[0-9a-fA-F]{4})+)/g;

function decodeRun(run: string): string {
	const units = run.match(/\\u[0-9a-fA-F]{4}/g)!.map((u) => parseInt(u.slice(2), 16));
	let out = "";
	for (let i = 0; i < units.length; i++) {
		const u = units[i]!;
		const next = units[i + 1];
		const literal = (n: number) => `\\u${n.toString(16).padStart(4, "0")}`;
		if (u >= 0xd800 && u <= 0xdbff && next !== undefined && next >= 0xdc00 && next <= 0xdfff) {
			out += String.fromCharCode(u, next);
			i++;
		}
		// ASCII escapes ("\u003c") can be a payload under test, and a lone surrogate is not text: both stay.
		else if (u < 0x80 || (u >= 0xd800 && u <= 0xdfff)) out += literal(u);
		else out += String.fromCharCode(u);
	}
	return out;
}

/** Text with written-out \uXXXX escapes of non-ASCII characters turned into the characters. Code spans and code blocks are left alone. */
export function restoreEscapesInText(text: string): string {
	if (!text.includes("\\u")) return text;
	return text.replace(CODE_OR_ESCAPES, (all, code: string | undefined) => (code !== undefined ? all : decodeRun(all)));
}

/** restoreEscapesInText applied to every string of a tool input. */
export function restoreEscapes<T>(value: T): T {
	if (typeof value === "string") return restoreEscapesInText(value) as T;
	if (Array.isArray(value)) return value.map((v) => restoreEscapes(v)) as T;
	if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, restoreEscapes(v)])) as T;
	return value;
}

/**
 * Names of the tool's fields that were written as markup inside a string value: `<parameter name="impact">`,
 * or `</impact>` directly followed by `<evidence>`. HTML in evidence does not match: a closing field tag
 * alone, or one followed by a tag that is not a field, is ordinary text.
 */
export function leakedFields(args: unknown, fieldNames: readonly string[]): string[] {
	if (!fieldNames.length) return [];
	const names = fieldNames.map((n) => n.replace(/[^\w]/g, "")).join("|");
	const param = new RegExp(`<parameter name="(${names})">`, "g");
	const pair = new RegExp(`</(?:${names})>\\s*<(${names})>`, "g");
	const found = new Set<string>();
	const visit = (v: unknown): void => {
		if (typeof v === "string") {
			if (!v.includes("<")) return;
			for (const re of [param, pair]) for (const m of v.matchAll(re)) found.add(m[1]!);
		} else if (Array.isArray(v)) v.forEach(visit);
		else if (v && typeof v === "object") Object.values(v).forEach(visit);
	};
	visit(args);
	return [...found];
}

export function leakedFieldsMessage(tool: string, fields: string[]): string {
	return `${tool} was not recorded: the call is malformed. The field(s) ${fields.join(", ")} were written as markup (for example </description> or <parameter name="${fields[0]}">) inside another field's text instead of as their own fields. Call ${tool} again with every field as a separate JSON property and no such markup in any value.`;
}
