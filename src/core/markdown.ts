// Markdown safety for reports built from recorded text and model replies. Recorded text often holds
// shell variables ($TOKEN, ${id}) and markup-like output (<script>); Markdown viewers with math
// support (KaTeX) read text between two "$" as a formula and fail to render it, and "<" can start
// raw HTML. escapeMarkdownText escapes these characters everywhere except inside code, so both
// reports can be built first and made safe in one pass. See docs/DESIGN.md §17.4.

const FENCE = /^\s*(`{3,}|~{3,})/;

/** Escape "$" and tag-like "<" in one line of prose, leaving code spans untouched. */
export function escapeInline(line: string): string {
	let out = "";
	let i = 0;
	let plain = "";
	const flush = () => {
		out += plain.replace(/(?<!\\)\$/g, "\\$").replace(/<(?=[A-Za-z/!?])/g, "&lt;");
		plain = "";
	};
	while (i < line.length) {
		if (line[i] === "`") {
			let n = 1;
			while (line[i + n] === "`") n++;
			const run = "`".repeat(n);
			// A code span closes with a backtick run of exactly the same length.
			let close = -1;
			for (let j = line.indexOf(run, i + n); j >= 0; j = line.indexOf(run, j + 1)) {
				if (line[j - 1] !== "`" && line[j + n] !== "`") {
					close = j;
					break;
				}
			}
			if (close >= 0) {
				flush();
				out += line.slice(i, close + n);
				i = close + n;
				continue;
			}
			plain += run;
			i += n;
			continue;
		}
		plain += line[i];
		i++;
	}
	flush();
	return out;
}

/** Escape a whole Markdown document outside fenced code blocks, code spans, and HTML comment lines. */
export function escapeMarkdownText(markdown: string): string {
	let fence: string | undefined;
	return markdown
		.split("\n")
		.map((line) => {
			const m = FENCE.exec(line);
			if (fence) {
				if (m && m[1]![0] === fence[0] && m[1]!.length >= fence.length && !line.slice(m[0].length).trim()) fence = undefined;
				return line;
			}
			if (m) {
				fence = m[1];
				return line;
			}
			if (/^\s*<!--.*-->\s*$/.test(line)) return line;
			return escapeInline(line);
		})
		.join("\n");
}

/** Code fence lines (``` or ~~~) that open a block without a matching close, as a closing line to append. */
export function unclosedFence(text: string): string | undefined {
	let fence: string | undefined;
	for (const line of text.split("\n")) {
		const m = FENCE.exec(line);
		if (!m) continue;
		if (!fence) fence = m[1];
		else if (m[1]![0] === fence[0] && m[1]!.length >= fence.length && !line.slice(m[0].length).trim()) fence = undefined;
	}
	return fence;
}

/**
 * A list item whose text keeps its line breaks and code blocks: continuation lines are indented under
 * the bullet, and a code block the text leaves open is closed.
 */
export function listItem(text: string, indent = "  "): string[] {
	const lines = text.replace(/\r\n?/g, "\n").trim().split("\n");
	const open = unclosedFence(text);
	if (open) lines.push(open);
	return lines.map((line, i) => (i === 0 ? `- ${line}` : line.trim() ? `${indent}${line}` : ""));
}
