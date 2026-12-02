// The fixed texts of both reports for one language (docs/DESIGN.md §25.4): built in for Korean and
// English, translated by the model once and stored in the DB for every other language.
import type { Db } from "../core/db.ts";
import { acceptTranslation, type FlatLabels, flattenLabels, getStoredLabels, inflateLabels, parseJsonObject, storeLabels, translationPrompt } from "../core/labels.ts";
import { baseLanguage, languageName } from "../core/language.ts";
import { REPORT_LABELS, SEVERITY_LABELS } from "../core/report.ts";
import { CONSOLIDATED_LABELS } from "./render.ts";
import { FAMILY_LABELS, TYPE_LABELS } from "./types.ts";

const english = () => ({ run: REPORT_LABELS.en, severity: SEVERITY_LABELS, consolidated: CONSOLIDATED_LABELS.en, types: TYPE_LABELS.en, families: FAMILY_LABELS.en });
export type LabelPack = ReturnType<typeof english>;

export function englishLabels(): FlatLabels {
	return flattenLabels(english() as never);
}

/** True when the language uses one of the built-in sets, so nothing needs translating. */
export function builtInLabels(language: string | undefined): boolean {
	const name = languageName(language);
	return !name || name === "Korean" || name === "English";
}

/** The stored texts of a language laid over the English ones; undefined for built-in languages and when none are stored. */
export function labelPack(db: Db, language: string | undefined): LabelPack | undefined {
	if (builtInLabels(language)) return undefined;
	const stored = getStoredLabels(db, languageName(language)!);
	return stored ? inflateLabels(english() as never, stored) : undefined;
}

export type CompleteFn = (system: string, user: string) => Promise<string>;

/**
 * Translate the fixed texts into the language unless that was done before. One model call; texts whose
 * translation fails a check keep the English wording (and are stored as such, so they are not asked
 * again). Texts added after the stored translation, such as new finding types, are translated in one
 * more call. Never throws: without a translation the reports use the English texts.
 */
export async function ensureLabels(db: Db, language: string | undefined, complete: CompleteFn | undefined): Promise<{ status: "built-in" | "stored" | "translated" | "failed"; rejected?: string[]; error?: string }> {
	if (builtInLabels(language)) return { status: "built-in" };
	const name = languageName(language)!;
	const stored = getStoredLabels(db, name);
	const english = englishLabels();
	const source = stored ? Object.fromEntries(Object.entries(english).filter(([k]) => !(k in stored))) : english;
	if (stored && !Object.keys(source).length) return { status: "stored" };
	if (!complete) return { status: stored ? "stored" : "failed", ...(stored ? {} : { error: "no model available" }) };
	try {
		const prompt = translationPrompt(name, source);
		const { labels, rejected } = acceptTranslation(source, parseJsonObject(await complete(prompt.system, prompt.user)));
		// A reply that is mostly unusable is not kept, so the next report tries again.
		if (Object.keys(labels).length < Object.keys(source).length / 2)
			return { status: stored ? "stored" : "failed", rejected, error: "the reply was not a usable translation" };
		storeLabels(db, name, { ...source, ...stored, ...labels }, "model");
		return { status: "translated", rejected };
	} catch (error) {
		return { status: "failed", error: error instanceof Error ? error.message : String(error) };
	}
}

export { baseLanguage };
