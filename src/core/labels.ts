// Fixed texts of the reports in languages other than the two built in (docs/DESIGN.md §25.4).
// A table of texts (strings, nested tables, and functions that fill values into a sentence) is
// flattened into "key -> template", translated once per language by the model, checked, stored in the
// DB, and laid back over the English table. A text whose translation fails a check stays English.
import type { Db } from "./db.ts";

export type FlatLabels = Record<string, string>;

/** "{0}", "{1}", ... stand for the values a text function fills in. */
const slot = (i: number) => `{${i}}`;

export function flattenLabels(table: Record<string, unknown>, prefix = ""): FlatLabels {
	const out: FlatLabels = {};
	for (const [key, value] of Object.entries(table)) {
		const k = prefix ? `${prefix}.${key}` : key;
		if (typeof value === "string") out[k] = value;
		else if (typeof value === "function") out[k] = String((value as (...a: string[]) => string)(...Array.from({ length: value.length }, (_x, i) => slot(i))));
		else if (value && typeof value === "object") Object.assign(out, flattenLabels(value as Record<string, unknown>, k));
	}
	return out;
}

const fillTemplate = (template: string, args: unknown[]) =>
	template
		.replace(/\{(\d)\}/g, (_m, i) => String(args[Number(i)] ?? ""))
		// A value that was left out leaves its brackets behind: "3 findings ()".
		.replace(/\s*[(\uff08]\s*[)\uff09]/g, "");

/** The table with every text that `flat` has replaced; the shape (and so the code that uses it) stays the same. */
export function inflateLabels<T extends Record<string, unknown>>(base: T, flat: FlatLabels, prefix = ""): T {
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(base)) {
		const k = prefix ? `${prefix}.${key}` : key;
		const text = flat[k];
		if (typeof value === "string") out[key] = text ?? value;
		else if (typeof value === "function") out[key] = text ? (...args: unknown[]) => fillTemplate(text, args) : value;
		else if (value && typeof value === "object") out[key] = inflateLabels(value as Record<string, unknown>, flat, k);
		else out[key] = value;
	}
	return out as T;
}

const slots = (s: string) => (s.match(/\{\d\}/g) ?? []).sort().join("");
const count = (s: string, ch: string) => s.split(ch).length - 1;

/** Why a translated text cannot replace the English one, or undefined when it can. */
export function translationProblem(english: string, translated: unknown): string | undefined {
	if (typeof translated !== "string" || !translated.trim()) return "is missing or empty";
	const t = translated;
	if (slots(t) !== slots(english)) return `must keep the placeholders ${slots(english) || "(none)"}`;
	if (count(t, "\n") !== count(english, "\n")) return "must keep the line breaks";
	if (english.includes("|")) {
		// A table header: the same number of columns, and the alignment row unchanged.
		if (count(t, "|") !== count(english, "|")) return "must keep the same table columns";
		if (t.split("\n")[1] !== english.split("\n")[1]) return "must keep the second line of the table header as it is";
	}
	const numbered = /^\d+\. /.exec(english)?.[0];
	if (numbered && !t.startsWith(numbered)) return `must start with "${numbered}"`;
	const appendix = /^Appendix ([A-Z])\./.exec(english)?.[1];
	if (appendix && !t.includes(`${appendix}.`)) return `must contain "${appendix}."`;
	if (count(t, "`") !== count(english, "`")) return "must keep the code spans";
	if ([...t].length > [...english].length * 4 + 40) return "is too long";
	return undefined;
}

/** The translations that pass the checks, and the keys that did not (they keep the English text). */
export function acceptTranslation(english: FlatLabels, reply: unknown): { labels: FlatLabels; rejected: string[] } {
	const labels: FlatLabels = {};
	const rejected: string[] = [];
	const given = reply && typeof reply === "object" ? (reply as Record<string, unknown>) : {};
	for (const [key, text] of Object.entries(english)) {
		const problem = translationProblem(text, given[key]);
		if (problem) rejected.push(`${key} ${problem}`);
		else labels[key] = given[key] as string;
	}
	return { labels, rejected };
}

export function translationPrompt(language: string, english: FlatLabels): { system: string; user: string } {
	return {
		system: "You translate the fixed texts of a software security review report. Reply with one JSON object and nothing else.",
		user: `Translate the values of this JSON object into ${language}, in the register of a formal technical report. Keep every key unchanged.

Rules:
- Keep placeholders such as {0} and {1} exactly; move them where the grammar of ${language} needs them.
- Keep a leading number ("1. ") and an appendix letter ("A.", "B.") as they are.
- A value with "|" is a Markdown table header: translate the column names, keep the number of columns, and keep its second line (the "|---|" row) character for character.
- Keep text in backticks, the words "run", "finding", "intent", "goal", "fact", "artifact", "CWE", and product names as they are.
- Translate short labels as short labels, not sentences.

${JSON.stringify(english, null, 1)}`,
	};
}

/** The first JSON object in a model reply. */
export function parseJsonObject(reply: string): unknown {
	const start = reply.indexOf("{");
	const end = reply.lastIndexOf("}");
	if (start < 0 || end <= start) return undefined;
	try {
		return JSON.parse(reply.slice(start, end + 1));
	} catch {
		return undefined;
	}
}

const key = (language: string) => `labels:${language.toLowerCase()}`;

export function getStoredLabels(db: Db, language: string): FlatLabels | undefined {
	const row = db.prepare("SELECT value FROM meta WHERE key = ?").get(key(language)) as { value: string } | undefined;
	if (!row) return undefined;
	try {
		const v = JSON.parse(row.value) as { labels?: FlatLabels };
		return v.labels && typeof v.labels === "object" ? v.labels : undefined;
	} catch {
		return undefined;
	}
}

export function storeLabels(db: Db, language: string, labels: FlatLabels, source: string): void {
	db.prepare("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(key(language), JSON.stringify({ labels, source, at: new Date().toISOString() }));
}
