// Quiet syntax colors for code shown in the page (docs/web-ui/DESIGN.md §2.3 "코드"): JSON, shell
// commands, and HTTP messages. Text the page cannot tell apart stays plain. This file only splits text
// into kinds; components.tsx builds elements from the pieces, never HTML (the text may come from a target).
export type Lang = "json" | "shell" | "http";

/** Token kinds and their class: key, string, number or literal, punctuation, muted (flags, header values), command. */
type Kind = "k" | "s" | "n" | "p" | "m" | "c";
export type Piece = string | { kind: Kind; text: string };

const SHELL_INFO = new Set(["bash", "sh", "shell", "zsh", "console", "shell-session", "terminal"]);
const JSON_INFO = new Set(["json", "jsonc", "json5", "jsonl"]);

/** The language named by a fence's info string ("```json"), if it is one the page colors. */
export function langOfInfo(info: string): Lang | undefined {
	const word = info.trim().split(/\s+/)[0]?.toLowerCase() ?? "";
	if (JSON_INFO.has(word)) return "json";
	if (SHELL_INFO.has(word)) return "shell";
	if (word === "http") return "http";
	return undefined;
}

const REQUEST_LINE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE) \S+( HTTP\/[\d.]+)?$/;
const STATUS_LINE = /^HTTP\/[\d.]+ \d{3}\b/;
/** Commands an agent runs that start a line of shell; enough to tell a command from prose or output. */
const COMMANDS =
	/^(\$ |curl|wget|http|https|nc|ncat|nmap|ssh|scp|python3?|node|npm|npx|pip3?|go|git|grep|rg|find|ls|cat|head|tail|sed|awk|jq|echo|printf|for|while|if|cd|export|sqlite3|openssl|base64|xxd|sleep|timeout|ffuf|sqlmap|gobuster|nikto|docker|kubectl|make|chmod|mkdir|rm|cp|mv|tee|sort|uniq|wc|cut|tr|env|sudo)\b/;

/** What the text looks like, for text that names no language. JSON that was cut off still counts. */
export function sniff(text: string, kinds: readonly Lang[] = ["json", "shell", "http"]): Lang | undefined {
	const found = sniffAny(text);
	return found && kinds.includes(found) ? found : undefined;
}

function sniffAny(text: string): Lang | undefined {
	const t = text.trim();
	if (!t) return undefined;
	const first = t.split("\n", 1)[0]!.trim();
	if (REQUEST_LINE.test(first) || STATUS_LINE.test(first)) return "http";
	if (/^[[{]/.test(t)) {
		try {
			JSON.parse(t);
			return "json";
		} catch {
			// A long reply is clipped: keys in quotes followed by a colon still make it JSON.
			if (/^[[{]\s*("[^"\n]*"\s*:|[[{"\d-]|true|false|null)/.test(t)) return "json";
		}
	}
	if (COMMANDS.test(first)) return "shell";
	return undefined;
}

function scan(src: string, re: RegExp, pick: (m: RegExpExecArray) => Piece[]): Piece[] {
	const out: Piece[] = [];
	let at = 0;
	re.lastIndex = 0;
	for (let m = re.exec(src); m; m = re.exec(src)) {
		if (m[0] === "") {
			re.lastIndex++;
			continue;
		}
		if (m.index > at) out.push(src.slice(at, m.index));
		out.push(...pick(m));
		at = re.lastIndex;
	}
	if (at < src.length) out.push(src.slice(at));
	return out;
}

const JSON_TOKEN = /("(?:[^"\\\n]|\\.)*"?)(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|([{}[\],:])/g;

function json(src: string): Piece[] {
	return scan(src, JSON_TOKEN, (m) => {
		if (m[1] !== undefined) return m[2] ? [{ kind: "k", text: m[1] }, { kind: "p", text: m[2] }] : [{ kind: "s", text: m[1] }];
		if (m[3] || m[4]) return [{ kind: "n", text: m[0] }];
		return [{ kind: "p", text: m[0] }];
	});
}

const SHELL_TOKEN =
	/((?<=^|\s)#[^\n]*)|("(?:[^"\\]|\\.)*"?|'[^']*'?)|(\$\{[^}\n]*\}?|\$\(|\$[A-Za-z_][A-Za-z0-9_]*|\$[0-9?#@!*$-])|(\|\||&&|[|;&]|\\\n|[()])|((?<=^|[\s(])--?[A-Za-z][\w-]*(?:=)?)|((?<=^|[\s;|&(])[A-Za-z_./][\w./+-]*)/gm;
/** Words before a command that are not the command: sudo curl ..., do curl ... (the command follows). */
const PREFIX = new Set(["sudo", "env", "time", "timeout", "nohup", "exec", "then", "do", "else", "elif", "if", "while", "until", "!"]);
/** Shell words that close or open a construct where no command follows directly. */
const KEYWORD = new Set(["for", "in", "done", "fi", "esac", "case", "select", "function"]);

function shell(src: string): Piece[] {
	// A transcript with "$ " prompts: only the commands after them are colored; the lines between are output.
	if (src.trimStart().startsWith("$ ")) {
		const out: Piece[] = [];
		const lines = src.split("\n");
		lines.forEach((line, i) => {
			if (line.startsWith("$ ")) out.push({ kind: "p", text: "$ " }, ...command(line.slice(2)));
			else out.push(line);
			if (i < lines.length - 1) out.push("\n");
		});
		return out;
	}
	return command(src);
}

function command(src: string): Piece[] {
	let start = true;
	return scan(src, SHELL_TOKEN, (m) => {
		if (m[1] !== undefined) return [{ kind: "p", text: m[1] }];
		if (m[2] !== undefined) {
			start = false;
			return [{ kind: "s", text: m[2] }];
		}
		if (m[3] !== undefined) {
			if (m[3] === "$(") start = true;
			return [{ kind: "n", text: m[3] }];
		}
		if (m[4] !== undefined) {
			if (m[4] === "\\\n") return [{ kind: "p", text: "\\" }, "\n"];
			if (m[4] !== ")") start = true;
			return [{ kind: "p", text: m[4] }];
		}
		if (m[5] !== undefined) return [{ kind: "m", text: m[5] }];
		const word = m[6]!;
		if (KEYWORD.has(word) && (start || word === "in")) {
			start = false;
			return [{ kind: "m", text: word }];
		}
		if (!start) return [word];
		// FOO=bar before a command sets a variable; the command comes after it.
		if (src[m.index + word.length] === "=") return [word];
		if (PREFIX.has(word)) return [{ kind: "m", text: word }];
		start = false;
		return [{ kind: "c", text: word }];
	});
}

function http(src: string): Piece[] {
	const out: Piece[] = [];
	let headers = false;
	const lines = src.split("\n");
	lines.forEach((line, i) => {
		let m: RegExpExecArray | null;
		if ((m = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)( \S+)( HTTP\/[\d.]+)?\s*$/.exec(line))) {
			headers = true;
			out.push({ kind: "c", text: m[1]! }, m[2]!, ...(m[3] ? [{ kind: "p" as const, text: m[3] }] : []));
		} else if ((m = /^(HTTP\/[\d.]+ )(\d{3})(.*)$/.exec(line))) {
			headers = true;
			out.push({ kind: "p", text: m[1]! }, { kind: "c", text: m[2]! }, m[3]!);
		} else if (headers && (m = /^([A-Za-z0-9-]+)(:)(.*)$/.exec(line))) {
			out.push({ kind: "k", text: m[1]! }, { kind: "p", text: m[2]! }, { kind: "m", text: m[3]! });
		} else {
			if (!line.trim()) headers = false;
			out.push(...(/^\s*[[{]/.test(line) ? json(line) : [line]));
		}
		if (i < lines.length - 1) out.push("\n");
	});
	return out;
}

/** The pieces of the text with their kinds; exported for the tests. */
export function tokens(text: string, lang: Lang): Piece[] {
	return lang === "json" ? json(text) : lang === "shell" ? shell(text) : http(text);
}

/** What a command printed: JSON or an HTTP message is colored; other output stays plain (it is not shell). */
export const OUTPUT: readonly Lang[] = ["json", "http"];

/**
 * A line of prose split into text and code spans. A span opens with a run of backticks and closes
 * with a run of exactly the same length on the same line, so code that holds a backtick is written
 * in a longer run (``a `b` c``). One space of padding on both sides is dropped. A run that is never
 * closed stays text.
 */
export function codeSpans(text: string): Array<string | { code: string }> {
	const out: Array<string | { code: string }> = [];
	let plain = "";
	let i = 0;
	while (i < text.length) {
		if (text[i] !== "`") {
			plain += text[i++];
			continue;
		}
		let n = 1;
		while (text[i + n] === "`") n++;
		const run = "`".repeat(n);
		const eol = text.indexOf("\n", i);
		const end = eol < 0 ? text.length : eol;
		let close = -1;
		for (let j = text.indexOf(run, i + n); j >= 0 && j < end; j = text.indexOf(run, j + 1)) {
			if (text[j - 1] !== "`" && text[j + n] !== "`") {
				close = j;
				break;
			}
		}
		let code = close < 0 ? "" : text.slice(i + n, close);
		if (code.length > 2 && code.startsWith(" ") && code.endsWith(" ") && code.trim()) code = code.slice(1, -1);
		if (!code.trim()) {
			// Not closed, or nothing inside: the backticks are text.
			plain += run;
			i += n;
			continue;
		}
		if (plain) out.push(plain);
		plain = "";
		out.push({ code });
		i = close + n;
	}
	if (plain) out.push(plain);
	return out;
}

/** A record's text split into prose and fenced blocks (```info). A fence left open runs to the end. */
export function fences(text: string): Array<{ code: false; text: string } | { code: true; text: string; info: string }> {
	const parts: Array<{ code: false; text: string } | { code: true; text: string; info: string }> = [];
	// The block ends at a line of ``` or, left open, at the end of the text (not of a line: the m flag).
	const re = /^[ \t]*```([^\n`]*)\n([\s\S]*?)(?:\n[ \t]*```[ \t]*(?=\n|$)|(?![\s\S]))/gm;
	let at = 0;
	for (let m = re.exec(text); m; m = re.exec(text)) {
		if (m.index > at) parts.push({ code: false, text: text.slice(at, m.index) });
		parts.push({ code: true, info: m[1]!.trim(), text: m[2]!.replace(/\n$/, "") });
		at = re.lastIndex;
	}
	if (at < text.length) parts.push({ code: false, text: text.slice(at) });
	return parts;
}
