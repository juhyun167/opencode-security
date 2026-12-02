// The GhidraMCP server of this machine (docs/DESIGN.md §8.2). opencode-security does not start or
// stop it: the user runs it (for example as the systemd user unit ghidra-mcp-headless), and it is
// found by its Unix socket in $XDG_RUNTIME_DIR/ghidra-mcp. The server speaks HTTP: /mcp/health,
// /mcp/schema with every endpoint and its parameters, and one path per endpoint.
import { readdirSync, statSync } from "node:fs";
import { request } from "node:http";
import { userInfo } from "node:os";
import { isAbsolute, join } from "node:path";

/** Where the server listens: a Unix socket, or a TCP address. */
export type GhidraServer = { kind: "socket"; path: string } | { kind: "url"; origin: string };

export interface GhidraParam {
	name: string;
	type: string;
	source: "query" | "body";
	required: boolean;
	description?: string;
	default?: unknown;
	aliases?: string[];
}

export interface GhidraEndpoint {
	path: string;
	method: string;
	description: string;
	category: string;
	read_only: boolean;
	destructive: boolean;
	params: GhidraParam[];
}

export interface GhidraHealth {
	version: string;
	ghidraVersion?: string;
	kind?: string;
	/** A project is open: programs can be imported. */
	project: boolean;
	projectName?: string;
}

export type GhidraAvailability = { ok: true; server: GhidraServer; health: GhidraHealth; endpoints: GhidraEndpoint[] } | { ok: false; reason: string };

export const SERVICE_HINT = "start it with: systemctl --user start ghidra-mcp-headless";

export function describeServer(s: GhidraServer): string {
	return s.kind === "socket" ? s.path : s.origin;
}

function socketDir(env: NodeJS.ProcessEnv): string {
	if (env.GHIDRA_MCP_SOCKET_DIR?.trim()) return env.GHIDRA_MCP_SOCKET_DIR.trim();
	const runtime = env.XDG_RUNTIME_DIR?.trim() || `/run/user/${userInfo().uid}`;
	return join(runtime, "ghidra-mcp");
}

/** Candidate servers, in order: the configured one alone, else every socket of the directory, newest first. */
export function candidateServers(configured: string | undefined, env: NodeJS.ProcessEnv = process.env): GhidraServer[] {
	const named = configured?.trim() || env.GHIDRA_MCP_SERVER?.trim();
	if (named) {
		if (/^https?:\/\//i.test(named)) return [{ kind: "url", origin: named.replace(/\/+$/, "") }];
		return isAbsolute(named) ? [{ kind: "socket", path: named }] : [];
	}
	const dir = socketDir(env);
	let names: string[];
	try {
		names = readdirSync(dir).filter((n) => n.endsWith(".sock"));
	} catch {
		return [];
	}
	const found: Array<{ path: string; at: number }> = [];
	for (const n of names) {
		try {
			const st = statSync(join(dir, n));
			if (st.isSocket()) found.push({ path: join(dir, n), at: st.mtimeMs });
		} catch {
			// removed meanwhile
		}
	}
	return found.sort((a, b) => b.at - a.at).map((f) => ({ kind: "socket", path: f.path }));
}

export interface HttpResult {
	status: number;
	text: string;
}

/** One HTTP request to the server. Query values and the JSON body are sent as given. */
export function ghidraHttp(server: GhidraServer, method: string, path: string, opts: { query?: Record<string, string>; body?: unknown; timeoutMs?: number; signal?: AbortSignal } = {}): Promise<HttpResult> {
	return new Promise((resolve, reject) => {
		const qs = opts.query && Object.keys(opts.query).length ? `?${new URLSearchParams(opts.query).toString()}` : "";
		const payload = opts.body === undefined ? undefined : Buffer.from(JSON.stringify(opts.body));
		const headers: Record<string, string | number> = { accept: "application/json" };
		if (payload) Object.assign(headers, { "content-type": "application/json", "content-length": payload.length });
		const token = process.env.GHIDRA_MCP_AUTH_TOKEN?.trim();
		if (token) headers.authorization = `Bearer ${token}`;
		const target = server.kind === "socket" ? { socketPath: server.path, host: "localhost" } : (() => { const u = new URL(server.origin); return { host: u.hostname, port: Number(u.port || 80) }; })();
		const timeoutMs = opts.timeoutMs ?? 30_000;
		let done = false;
		const finish = (error: Error | undefined, result?: HttpResult) => {
			if (done) return;
			done = true;
			clearTimeout(timer);
			opts.signal?.removeEventListener("abort", onAbort);
			if (error) reject(error);
			else resolve(result!);
		};
		const req = request({ ...target, method, path: `${path}${qs}`, headers }, (res) => {
			const chunks: Buffer[] = [];
			res.on("data", (c: Buffer) => chunks.push(c));
			res.on("end", () => finish(undefined, { status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }));
			res.on("error", (e) => finish(e));
		});
		const onAbort = () => {
			req.destroy();
			finish(new Error("the call was cancelled"));
		};
		// The server keeps working on a request whose client left; the limit only frees the worker.
		const timer = setTimeout(() => {
			req.destroy();
			finish(new Error(`no answer from the Ghidra server within ${Math.round(timeoutMs / 1000)} seconds`));
		}, timeoutMs);
		req.on("error", (e) => finish(new Error(`the Ghidra server at ${describeServer(server)} cannot be reached (${(e as NodeJS.ErrnoException).code ?? e.message})`)));
		if (opts.signal?.aborted) return onAbort();
		opts.signal?.addEventListener("abort", onAbort, { once: true });
		if (payload) req.write(payload);
		req.end();
	});
}

function parse(text: string): any {
	try {
		return JSON.parse(text);
	} catch {
		return undefined;
	}
}

async function probeOne(server: GhidraServer): Promise<GhidraAvailability> {
	let health: any;
	try {
		health = parse((await ghidraHttp(server, "GET", "/mcp/health", { timeoutMs: 5_000 })).text);
	} catch (error) {
		return { ok: false, reason: (error as Error).message };
	}
	if (!health || health.status !== "ok") return { ok: false, reason: `${describeServer(server)} did not answer as a GhidraMCP server` };
	let schema: any;
	let info: any;
	try {
		schema = parse((await ghidraHttp(server, "GET", "/mcp/schema", { timeoutMs: 15_000 })).text);
		info = parse((await ghidraHttp(server, "GET", "/get_project_info", { timeoutMs: 5_000 })).text);
	} catch (error) {
		return { ok: false, reason: (error as Error).message };
	}
	if (!Array.isArray(schema?.tools) || !schema.tools.length) return { ok: false, reason: `the GhidraMCP server at ${describeServer(server)} gave no endpoint list (/mcp/schema)` };
	const endpoints: GhidraEndpoint[] = schema.tools
		.filter((t: any) => t && typeof t.path === "string" && typeof t.method === "string")
		.map((t: any) => ({
			path: t.path,
			method: String(t.method).toUpperCase(),
			description: String(t.description ?? ""),
			category: String(t.category ?? ""),
			// What the server does not call read-only is treated as changing; what it does not describe is treated as destructive.
			read_only: t.read_only === true,
			destructive: t.destructive !== false,
			params: Array.isArray(t.params) ? t.params.filter((p: any) => p && typeof p.name === "string").map((p: any) => ({ ...p, source: p.source === "body" ? "body" : "query", required: p.required === true, type: String(p.type ?? "string") })) : [],
		}));
	const v = health.version;
	return {
		ok: true,
		server,
		endpoints,
		health: {
			version: String(typeof v === "object" && v ? (v.plugin_version ?? "") : (v ?? "")),
			...(typeof v === "object" && v?.ghidra_version ? { ghidraVersion: String(v.ghidra_version) } : {}),
			...(health.server_kind ? { kind: String(health.server_kind) } : {}),
			project: info?.has_project === true,
			...(info?.project_name ? { projectName: String(info.project_name) } : {}),
		},
	};
}

/** Find a usable server: it answers, lists its endpoints, and has a project open. */
export async function probeGhidra(configured?: string, env: NodeJS.ProcessEnv = process.env): Promise<GhidraAvailability> {
	const candidates = candidateServers(configured, env);
	if (!candidates.length) return { ok: false, reason: configured ? `ghidraServer "${configured}" is not a socket path or an http:// URL` : `no GhidraMCP server is running (no socket in ${socketDir(env)}; ${SERVICE_HINT})` };
	let first: GhidraAvailability | undefined;
	let withoutProject: GhidraAvailability | undefined;
	for (const c of candidates) {
		const r = await probeOne(c);
		if (r.ok && r.health.project) return r;
		if (r.ok) withoutProject ??= r;
		else first ??= r;
	}
	if (withoutProject?.ok) return { ok: false, reason: `the GhidraMCP server at ${describeServer(withoutProject.server)} has no project open, so binaries cannot be imported (start it with --project <file.gpr>)` };
	return first ?? { ok: false, reason: "no GhidraMCP server answered" };
}

// ── cached state ────────────────────────────────────────────────
// Prompts and the tool list are built synchronously, so they read the last probe.

const TTL_MS = 20_000;
let cached: { key: string; at: number; value: GhidraAvailability } | undefined;
let running: Promise<GhidraAvailability> | undefined;

/** The last probe's result; "not checked yet" before the first one. */
export function ghidraAvailability(): GhidraAvailability {
	return cached?.value ?? { ok: false, reason: "the GhidraMCP server was not checked yet" };
}

/** Probe again unless the last result is fresh. */
export async function refreshGhidra(configured?: string, opts: { force?: boolean } = {}): Promise<GhidraAvailability> {
	const key = configured ?? "";
	if (!opts.force && cached && cached.key === key && Date.now() - cached.at < TTL_MS) return cached.value;
	running ??= probeGhidra(configured).then(
		(value) => {
			cached = { key, at: Date.now(), value };
			running = undefined;
			return value;
		},
		(error) => {
			running = undefined;
			return { ok: false as const, reason: (error as Error).message };
		},
	);
	return running;
}

/** For tests. */
export function resetGhidraCache(): void {
	cached = undefined;
	running = undefined;
}
