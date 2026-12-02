// The worker's Ghidra tools (docs/DESIGN.md §8.4): the GhidraMCP server's endpoints under
// opencode-security's control. The server is shared and runs outside the sandbox, so a worker never
// talks to it directly: binaries are imported from a copy into opencode-security's own project
// folder, every call names a program of that folder, and only endpoints that read or annotate a
// program are passed on. Long results are cut, with the whole text saved in the artifact directory.
import { existsSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { describeServer, type GhidraAvailability, type GhidraEndpoint, ghidraHttp, type GhidraParam, type GhidraServer } from "./client.ts";
import { analysisCopy, programPath, programRefusal, PROJECT_FOLDER } from "./store.ts";

export const GHIDRA_TOOL_NAMES = ["ghidra_open", "ghidra_reference", "ghidra_call", "ghidra_close"] as const;

const MAX_TEXT = 30_000;
const OPEN_TIMEOUT_MS = 30 * 60_000;

// ── which endpoints a worker may call ───────────────────────────

/** Whole categories that manage the project, the server, or files of this machine. */
const BLOCKED_CATEGORIES: Record<string, string> = {
	project: "it manages the server's project",
	server: "it manages a Ghidra repository server",
	headless: "it manages the server's project",
	utility: "it is the server's own bookkeeping",
	getter: "it reads the Ghidra window, which workers do not have",
	"decompile-tree": "it writes files on this machine",
};

/** Endpoints refused by name: opencode-security does these itself, or they run code or leave the program. */
const BLOCKED_PATHS: Record<string, string> = {
	"/run_ghidra_script": "scripts run outside the sandbox",
	"/run_script_inline": "scripts run outside the sandbox",
	"/list_scripts": "scripts are not available",
	"/import_file": "use security_ghidra_open",
	"/open_program": "use security_ghidra_open",
	"/close_program": "use security_ghidra_close",
	"/switch_program": "name the program in each call instead",
	"/save_all_programs": "use save_program for your program",
	"/exit_ghidra": "the server belongs to the user",
	"/list_open_programs": "it lists programs of other users of the server",
	"/list_project_files": "it lists programs of other users of the server",
	"/archive_ingest_function": "it sends data to an external archive service",
	"/archive_ingest_program": "it sends data to an external archive service",
};

/** Endpoints without a program that only compute. */
const PROGRAMLESS: ReadonlySet<string> = new Set(["/convert_number"]);

/** Parameters that name a program of the project: each must be one of opencode-security's. */
export function isProgramParam(name: string): boolean {
	return /(^|_)program(_|$)/i.test(name);
}

/** Parameters that name a file or directory of this machine. Data type categories are paths inside the program. */
function isHostPathParam(name: string): boolean {
	return name !== "category_path" && /(^|_)(dir|file|path|folder|url)$|(Dir|Path|File|Folder)$/.test(name);
}

/** Why a worker may not call this endpoint, or undefined when it may. */
export function endpointRefusal(e: GhidraEndpoint): string | undefined {
	if (BLOCKED_PATHS[e.path]) return BLOCKED_PATHS[e.path];
	if (BLOCKED_CATEGORIES[e.category]) return BLOCKED_CATEGORIES[e.category];
	if (e.destructive) return "it deletes or discards data";
	if (!PROGRAMLESS.has(e.path) && !e.params.some((p) => isProgramParam(p.name))) return "it does not name a program, so it cannot be limited to yours";
	const host = e.params.find((p) => isHostPathParam(p.name));
	if (host) return `its parameter ${host.name} names a file of this machine`;
	return undefined;
}

export function allowedEndpoints(all: readonly GhidraEndpoint[]): GhidraEndpoint[] {
	return all.filter((e) => !endpointRefusal(e));
}

const nameOf = (e: GhidraEndpoint) => e.path.replace(/^\//, "");

function findEndpoint(all: readonly GhidraEndpoint[], raw: string): GhidraEndpoint | undefined {
	const want = `/${raw.trim().replace(/^\/+/, "")}`;
	return all.find((e) => e.path === want);
}

// ── reference ───────────────────────────────────────────────────

function paramLine(p: GhidraParam): string {
	const d = (p.description ?? "").replace(/\s+/g, " ").trim();
	return `    ${p.name}${p.required ? "*" : ""} (${p.type})${d ? `: ${d.length > 220 ? `${d.slice(0, 220)}…` : d}` : ""}`;
}

function endpointEntry(e: GhidraEndpoint, full: boolean): string {
	const d = e.description.replace(/\s+/g, " ").trim();
	const head = `${nameOf(e)}  [${e.category}${e.read_only ? "" : ", changes the program"}]\n  ${full || d.length <= 300 ? d : `${d.slice(0, 300)}…`}`;
	const params = e.params.filter((p) => p.name !== "program");
	return params.length ? `${head}\n${params.map(paramLine).join("\n")}` : head;
}

/** Endpoints matching a task or a name, with their parameters (* marks required ones). */
export function reference(all: readonly GhidraEndpoint[], query: string): string {
	const allowed = allowedEndpoints(all);
	const q = query.trim().toLowerCase();
	if (!q) {
		const by = new Map<string, string[]>();
		for (const e of allowed) by.set(e.category, [...(by.get(e.category) ?? []), nameOf(e)]);
		return [`${allowed.length} endpoints, by category. Look one up by name or by task for its parameters.`, ...[...by].sort().map(([c, names]) => `${c}: ${names.sort().join(", ")}`)].join("\n");
	}
	const exact = findEndpoint(all, q);
	if (exact) {
		const refused = endpointRefusal(exact);
		return refused ? `${nameOf(exact)} is not available to workers: ${refused}.` : endpointEntry(exact, true);
	}
	const words = q.split(/[^a-z0-9]+/).filter((w) => w.length > 1);
	const scored = allowed
		.map((e) => {
			const name = nameOf(e).toLowerCase();
			const text = `${e.category} ${e.description}`.toLowerCase();
			let score = 0;
			for (const w of words) score += (name.includes(w) ? 4 : 0) + (text.includes(w) ? 1 : 0);
			return { e, score };
		})
		.filter((x) => x.score > 0)
		.sort((a, b) => b.score - a.score || nameOf(a.e).localeCompare(nameOf(b.e)));
	if (!scored.length) return `No endpoint matches "${query}". Call security_ghidra_reference with an empty query for the list by category.`;
	const top = scored.slice(0, 8);
	const more = scored.slice(8, 30).map((x) => nameOf(x.e));
	return [...top.map((x) => endpointEntry(x.e, false)), ...(more.length ? [`Also matching: ${more.join(", ")}`] : [])].join("\n\n");
}

// ── calls ───────────────────────────────────────────────────────

export interface GhidraToolDeps {
	/** The server to use, probed again when the last answer is old. */
	server(): Promise<GhidraAvailability>;
	/** Refusal reason when the policy in force does not allow Ghidra (recorded by the caller). */
	refusal(): string | undefined;
	/** The worker's working directory: relative paths are resolved against it. */
	cwd: string;
	/** <data dir>/ghidra/store. */
	storeDir: string;
	/** Where full outputs that were cut are saved. */
	artifactDir: string;
	/** Upper bound for one security_ghidra_call, in seconds. */
	callTimeoutSeconds: number;
	/** The worker's session: the program it opened last is its default. */
	sessionId: string;
	signal?: AbortSignal;
}

/** Programs held open by sessions of this process: a program is closed when its last holder lets go. */
const holders = new Map<string, Set<string>>();
const current = new Map<string, string>();

function hold(program: string, sessionId: string): void {
	const set = holders.get(program) ?? new Set<string>();
	set.add(sessionId);
	holders.set(program, set);
	current.set(sessionId, program);
}

/** Drop a session's holds; returns the programs nobody of this process holds any more. */
export function releaseSession(sessionId: string, only?: string): string[] {
	const free: string[] = [];
	for (const [program, set] of holders) {
		if (only && program !== only) continue;
		if (!set.delete(sessionId)) continue;
		if (!set.size) {
			holders.delete(program);
			free.push(program);
		}
	}
	if (!only || current.get(sessionId) === only) current.delete(sessionId);
	return free;
}

/** Save and close programs on the server. Failures are returned, never thrown: closing is cleanup. */
export async function closePrograms(server: GhidraServer, programs: readonly string[]): Promise<string[]> {
	const failed: string[] = [];
	for (const name of programs) {
		try {
			const r = parseJson((await ghidraHttp(server, "POST", "/close_program", { body: { name, save: true }, timeoutMs: 120_000 })).text);
			if (r?.error && !/not open|not found/i.test(String(r.error))) failed.push(`${name}: ${r.error}`);
		} catch (error) {
			failed.push(`${name}: ${(error as Error).message}`);
		}
	}
	return failed;
}

function parseJson(text: string): any {
	try {
		return JSON.parse(text);
	} catch {
		return undefined;
	}
}

async function usable(deps: GhidraToolDeps): Promise<Extract<GhidraAvailability, { ok: true }>> {
	const refused = deps.refusal();
	if (refused) throw new Error(`${refused}. Ghidra cannot be used now; continue without it, or complete as blocked and say what the analysis was for.`);
	const a = await deps.server();
	if (!a.ok) throw new Error(`Ghidra cannot be used now: ${a.reason}. Continue without it, or complete as blocked and say what the analysis was for.`);
	return a;
}

let saved = 0;
function shown(deps: GhidraToolDeps, text: string, tool: string): string {
	if (text.length <= MAX_TEXT) return text;
	const dir = join(deps.artifactDir, "ghidra");
	mkdirSync(dir, { recursive: true });
	const file = join(dir, `${tool.replace(/[^\w-]/g, "_")}-${Date.now()}-${++saved}.txt`);
	writeFileSync(file, text);
	return `${text.slice(0, MAX_TEXT)}\n\n[opencode-security: output cut at ${MAX_TEXT} of ${text.length} characters; the whole output is in ${file}. Narrow the call (offset, limit, filter) rather than reading the file whole.]`;
}

/** The program a call works on: the one named, else the one this session opened last. */
function programOf(deps: GhidraToolDeps, named: unknown): string {
	const program = typeof named === "string" && named.trim() ? named.trim() : current.get(deps.sessionId);
	if (!program) throw new Error("no program is open for you: open the binary with security_ghidra_open first, or pass program");
	const refused = programRefusal(program, deps.storeDir);
	if (refused) throw new Error(refused);
	return program;
}

export async function ghidraOpen(deps: GhidraToolDeps, p: { path?: unknown; language?: unknown; compiler_spec?: unknown }): Promise<string> {
	const a = await usable(deps);
	const raw = String(p.path ?? "").trim();
	if (!raw) throw new Error("path is required");
	const expanded = raw === "~" ? homedir() : raw.startsWith("~/") ? join(homedir(), raw.slice(2)) : raw;
	const file = isAbsolute(expanded) ? expanded : resolve(deps.cwd, expanded);
	if (!existsSync(file) || !statSync(file).isFile()) throw new Error(`${file} is not a file`);
	const copy = await analysisCopy(file, deps.storeDir);
	const program = programPath(copy);
	const body: Record<string, unknown> = { file_path: copy.copy, project_folder: `${PROJECT_FOLDER}/${copy.sha256}`, auto_analyze: true };
	if (typeof p.language === "string" && p.language.trim()) body.language = p.language.trim();
	if (typeof p.compiler_spec === "string" && p.compiler_spec.trim()) body.compiler_spec = p.compiler_spec.trim();
	const r = await ghidraHttp(a.server, "POST", "/import_file", { body, timeoutMs: OPEN_TIMEOUT_MS, ...(deps.signal ? { signal: deps.signal } : {}) });
	const result = parseJson(r.text);
	if (!result || result.error) throw new Error(`Ghidra could not import ${file}: ${result?.error ?? r.text.slice(0, 500)}`);
	// The server answers with the path it stored the program at; anything else would leave the folder.
	const at = typeof result.path === "string" ? result.path : program;
	if (at !== program) throw new Error(`Ghidra imported ${file} to ${at}, not ${program}; it is not used`);
	hold(program, deps.sessionId);
	return JSON.stringify(
		{
			program,
			original: file,
			sha256: copy.sha256,
			language: result.language,
			function_count: result.function_count,
			analysis: result.reused_existing ? "an earlier import of this content was reused: names and comments in it may come from other workers" : result.auto_analyzed ? "auto-analysis finished" : "imported without auto-analysis; call run_analysis",
			next: "This program is now your default for security_ghidra_call. Look endpoints up with security_ghidra_reference.",
		},
		null,
		1,
	);
}

export async function ghidraReference(deps: GhidraToolDeps, p: { query?: unknown }): Promise<string> {
	const a = await usable(deps);
	return shown(deps, reference(a.endpoints, String(p.query ?? "")), "reference");
}

function queryValue(v: unknown): string {
	return typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : JSON.stringify(v);
}

export async function ghidraCall(deps: GhidraToolDeps, p: { endpoint?: unknown; params?: unknown; program?: unknown }): Promise<string> {
	const a = await usable(deps);
	const raw = String(p.endpoint ?? "").trim();
	const e = findEndpoint(a.endpoints, raw);
	if (!e) {
		const near = allowedEndpoints(a.endpoints).map(nameOf).filter((n) => raw && (n.includes(raw.replace(/^\//, "")) || raw.includes(n))).slice(0, 8);
		throw new Error(`there is no endpoint "${raw}"${near.length ? ` (did you mean: ${near.join(", ")}?)` : ""}; look it up with security_ghidra_reference`);
	}
	const refused = endpointRefusal(e);
	if (refused) throw new Error(`${nameOf(e)} is not available to workers: ${refused}`);
	const given = p.params && typeof p.params === "object" && !Array.isArray(p.params) ? { ...(p.params as Record<string, unknown>) } : {};
	const byName = new Map<string, GhidraParam>();
	for (const param of e.params) {
		byName.set(param.name, param);
		for (const alias of param.aliases ?? []) if (!byName.has(alias)) byName.set(alias, param);
	}
	const query: Record<string, string> = {};
	const body: Record<string, unknown> = {};
	const programParams = e.params.filter((x) => isProgramParam(x.name));
	for (const [name, value] of Object.entries(given)) {
		if (value === undefined || value === null) continue;
		const param = byName.get(name);
		if (!param) throw new Error(`${nameOf(e)} has no parameter "${name}"; its parameters are: ${e.params.map((x) => `${x.name}${x.required ? "*" : ""}`).join(", ") || "(none)"}`);
		if (isProgramParam(param.name)) continue; // set below, after checking
		if (param.source === "query") query[name] = queryValue(value);
		else body[name] = value;
	}
	// Every program parameter is filled and checked: `program` defaults to the session's own, the
	// others (the two sides of a comparison) must be named.
	for (const param of programParams) {
		const named = param.name === "program" ? (p.program ?? given.program) : given[param.name];
		if (param.name !== "program" && !(typeof named === "string" && named.trim())) {
			if (param.required) throw new Error(`${nameOf(e)} needs ${param.name}: a program opened with security_ghidra_open`);
			continue;
		}
		const program = programOf(deps, named);
		if (param.source === "query") query[param.name] = program;
		else body[param.name] = program;
	}
	const missing = e.params.filter((x) => x.required && !isProgramParam(x.name) && given[x.name] === undefined && !(x.aliases ?? []).some((al) => given[al] !== undefined));
	if (missing.length) throw new Error(`${nameOf(e)} needs ${missing.map((x) => x.name).join(", ")}`);
	const sendsBody = e.method !== "GET" && e.method !== "HEAD";
	if (!sendsBody && Object.keys(body).length) throw new Error(`${nameOf(e)} takes no body parameters`);
	const r = await ghidraHttp(a.server, e.method, e.path, { query, ...(sendsBody ? { body } : {}), timeoutMs: deps.callTimeoutSeconds * 1000, ...(deps.signal ? { signal: deps.signal } : {}) });
	const result = parseJson(r.text);
	if (result && typeof result === "object" && !Array.isArray(result) && typeof result.error === "string") throw new Error(`${nameOf(e)}: ${result.error}`);
	if (r.status >= 400) throw new Error(`${nameOf(e)}: the server answered ${r.status}: ${r.text.slice(0, 500)}`);
	return shown(deps, r.text, nameOf(e));
}

export async function ghidraClose(deps: GhidraToolDeps, p: { program?: unknown }): Promise<string> {
	// Closing is always allowed, so a worker can let go of a program after Ghidra was switched off.
	const program = programOf(deps, p.program);
	const free = releaseSession(deps.sessionId, program);
	const a = await deps.server();
	if (!free.length) return `Released ${program}; another worker still uses it, so it stays open.`;
	if (!a.ok) return `Released ${program}; the server could not be reached to close it (${a.reason}).`;
	const failed = await closePrograms(a.server, free);
	return failed.length ? `Released ${program}; closing failed: ${failed.join("; ")}` : `Saved and closed ${program}.`;
}

export function ghidraToolDescriptions(callTimeoutSeconds: number): Record<(typeof GHIDRA_TOOL_NAMES)[number], string> {
	return {
		ghidra_open:
			"Open a compiled binary in Ghidra and make it your current program. opencode-security copies the file to .opencode-security/ghidra/store/<sha256>/ and imports the copy into its own folder of the Ghidra server's project, shared with other workers and runs; the target's directory is not changed. The first open runs auto-analysis and can take minutes. Give language (and compiler_spec) only for raw images Ghidra cannot identify, e.g. ARM:LE:32:Cortex.",
		ghidra_reference:
			'Look up the Ghidra server\'s endpoints by task or by name (for example "decompile function", "xrefs to address", "list strings", "rename_function"); returns the matching endpoints with their parameters, * marking required ones. An empty query lists every endpoint by category. Look an endpoint up before the first call to it.',
		ghidra_call: `Call one endpoint of the Ghidra server on your program: endpoint is its name from security_ghidra_reference, params its parameters as an object. program defaults to the one you opened last. You can read (functions, disassembly, decompilation, cross-references, strings, memory, data types) and annotate (rename, comment, set types and prototypes, create functions and labels); scripts, deleting, and project or server management are refused. Addresses are 0x<hex>. One call is limited to ${callTimeoutSeconds} seconds; page long lists with offset and limit. Runs outside the sandbox: analysis of the open program only.`,
		ghidra_close: "Save your program and release it; the server closes it when no other worker of this review uses it. Call it when your analysis of the binary is done.",
	};
}

export { describeServer };
