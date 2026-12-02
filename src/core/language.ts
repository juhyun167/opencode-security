// Checks of human-readable text against the review's output language. Some models mix Japanese kana,
// Chinese characters, or LaTeX math notation into Korean or English text; code, commands, and quoted
// output are exempt when they are written in backticks or code blocks. Used when workers record facts
// and findings (src/mcp/tools.ts) and when the consolidated report checks the model's sentences.

const KANA = /[\u3040-\u30ff\u31f0-\u31ff\uff66-\uff9f]/;
const HAN = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/;
/** "$\rightarrow$", "\(x \le y\)", "$O(n^2)$": formulas written for a math renderer. */
const MATH = /\$[^$\n]{0,80}(?:\\[A-Za-z]+|\^|_\{)[^$\n]{0,80}\$|\\\([^\n]{0,80}\\\)/;

/** Text without fenced code blocks and code spans. */
export function proseOnly(text: string): string {
	const kept: string[] = [];
	let fence: string | undefined;
	for (const line of String(text ?? "").split("\n")) {
		const m = /^\s*(`{3,}|~{3,})/.exec(line);
		if (fence) {
			if (m && m[1]![0] === fence[0] && m[1]!.length >= fence.length) fence = undefined;
		} else if (m) fence = m[1];
		else kept.push(line);
	}
	return kept.join("\n").replace(/(`+)[\s\S]*?\1/g, " ");
}

function sample(text: string, re: RegExp): string {
	const m = new RegExp(`.{0,12}(?:${re.source}).{0,12}`).exec(text);
	return m ? m[0].replace(/\s+/g, " ").trim() : "";
}

// ── the language of a run (docs/DESIGN.md §25) ──────────────────

const CODES: Record<string, string> = {
	ko: "Korean", en: "English", ja: "Japanese", zh: "Chinese", fr: "French", de: "German", es: "Spanish", pt: "Portuguese", it: "Italian",
	ru: "Russian", uk: "Ukrainian", ar: "Arabic", th: "Thai", hi: "Hindi", vi: "Vietnamese", id: "Indonesian", tr: "Turkish", pl: "Polish", nl: "Dutch",
};

const HANGUL = /[\uac00-\ud7a3]/;
const CYRILLIC = /[\u0400-\u04ff]/;
/** Scripts a language is written in. A language that is not listed (French, Spanish, ...) cannot be told from English by its letters. */
const SCRIPTS: Array<{ names: RegExp; script: RegExp }> = [
	{ names: /^korean$/i, script: HANGUL },
	{ names: /^japanese$/i, script: new RegExp(`${KANA.source}|${HAN.source}`) },
	{ names: /chinese|mandarin|cantonese/i, script: HAN },
	{ names: /^(russian|ukrainian|bulgarian|serbian|belarusian|kazakh|mongolian)$/i, script: CYRILLIC },
	{ names: /^(arabic|persian|farsi|urdu)$/i, script: /[\u0600-\u06ff]/ },
	{ names: /^thai$/i, script: /[\u0e00-\u0e7f]/ },
	{ names: /^(hindi|marathi|nepali)$/i, script: /[\u0900-\u097f]/ },
	{ names: /^greek$/i, script: /[\u0370-\u03ff]/ },
	{ names: /^hebrew$/i, script: /[\u0590-\u05ff]/ },
];

/**
 * The English name of a language from a name or a two-letter code ("ko", "korean", "Korean" give "Korean").
 * Undefined when the value does not look like a language name.
 */
export function languageName(value: unknown): string | undefined {
	if (typeof value !== "string") return undefined;
	const v = value.trim();
	if (CODES[v.toLowerCase()]) return CODES[v.toLowerCase()];
	if (!/^[A-Za-z][A-Za-z ()-]{2,39}$/.test(v)) return undefined;
	return v.replace(/\b[a-z]/g, (c) => c.toUpperCase());
}

/** The language a text is written in, as far as its letters tell: Korean, Japanese, Chinese, Russian, or else English. */
export function detectLanguageName(text: string): string {
	if (HANGUL.test(text)) return "Korean";
	if (KANA.test(text)) return "Japanese";
	if (HAN.test(text)) return "Chinese";
	if (CYRILLIC.test(text)) return "Russian";
	return "English";
}

/** Which of the two built-in sets of fixed texts and sentence rules applies: Korean, or English for every other language. */
export function baseLanguage(language: string | undefined): "ko" | "en" {
	return languageName(language) === "Korean" ? "ko" : "en";
}

const scriptOf = (name: string) => SCRIPTS.find((s) => s.names.test(name))?.script;

/**
 * Why a text is not in the language, or undefined when it is or when that cannot be told. Text of a
 * language with its own script must use it; other languages must not contain Korean. Short texts
 * (names, ids, a few words) are not judged.
 */
export function notInLanguage(text: string, language: string): string | undefined {
	const name = languageName(language);
	if (!name) return undefined;
	const p = proseOnly(text);
	const script = scriptOf(name);
	if (script) {
		const letters = p.match(/\p{L}/gu)?.length ?? 0;
		if (letters >= 12 && !script.test(p)) return `is not written in ${name}`;
	} else if (HANGUL.test(p)) return `contains Korean ("${sample(p, HANGUL)}"); write it in ${name}`;
	return undefined;
}

/**
 * Problems of one human-readable field; empty when the text is fine. `language` is a language name or
 * code. With `required`, text that is not in the language at all is a problem too.
 */
export function languageIssues(text: string, language: string, where: string, opts: { required?: boolean } = {}): string[] {
	const p = proseOnly(text);
	const out: string[] = [];
	const name = languageName(language) ?? "English";
	const japanese = name === "Japanese";
	const han = japanese || /chinese|mandarin|cantonese/i.test(name);
	if (!japanese && KANA.test(p)) out.push(`${where} contains Japanese kana ("${sample(p, KANA)}"); write it in ${name}`);
	else if (!han && HAN.test(p)) out.push(`${where} contains Chinese characters ("${sample(p, HAN)}"); write it in ${name}`);
	if (MATH.test(p)) out.push(`${where} uses math notation ("${sample(p, MATH)}"); write plain text, for example "->" or "<="`);
	if (opts.required && !out.length) {
		const wrong = notInLanguage(text, name);
		if (wrong) out.push(`${where} ${wrong}`);
	}
	return out;
}
