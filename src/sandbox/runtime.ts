// The only module that talks to the sandbox implementation (Anthropic sandbox-runtime, "srt").
// srt runs each command under the OS sandbox (macOS Seatbelt, Linux bubblewrap): direct network
// connections and writes outside the allowed paths fail, and the only way out is srt's local
// HTTP/SOCKS proxy, which asks opencode-security's judge about every connection. See docs/DESIGN.md §15.
//
// Two modes (docs/DESIGN.md §16.4). Normal: connections are judged by host and port. Inspection: the
// proxy also reads every HTTP request (terminating TLS) and asks the request judge; tunnels it
// cannot read are refused. srt fixes these options when its proxy starts, so changing mode restarts
// the proxy between commands.
import { spawn } from "node:child_process";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { acquirePlaceholders, type Lease } from "./placeholders.ts";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import tls from "node:tls";
import type { HttpRequestInfo } from "../policy/policy.ts";
import { netToolsPrelude, writeNetTools } from "./net-tools.ts";

export interface NetVerdict {
	allowed: boolean;
	reason: string;
	/** Allowed only because the caller is being observed: no rule covers the destination (see JudgeContext). */
	observed?: boolean;
}
/**
 * `observe`: the connection belongs to a process that is let through where no rule decides (the user's
 * login window, docs/DESIGN.md §26.7). A judge that honours it allows what only the default denies,
 * sets `observed`, and records no refusal; a deny rule still refuses.
 */
export interface JudgeContext {
	observe?: boolean;
}
/** Decides one outbound connection. Must not throw. */
export type NetJudge = (host: string, port: number | undefined, context?: JudgeContext) => Promise<NetVerdict>;
/** Decides one tunnel the inspecting proxy cannot read, by its first bytes (docs/DESIGN.md §28.5). Must not throw. */
export type TunnelJudge = (host: string, port: number, head: Uint8Array) => Promise<NetVerdict>;
/** Decides one HTTP request in inspection mode. Must not throw. */
export type RequestJudge = (request: HttpRequestInfo, context?: JudgeContext) => Promise<NetVerdict>;

/** A destination an observed process reached although no rule allows it. */
export interface ObservedHost {
	host: string;
	port?: number;
	/** Connections or requests let through. */
	count: number;
	/** The policy allows connecting; only some requests (method or path) were outside it. */
	requestsOnly?: boolean;
}

export interface SandboxFs {
	denyRead: string[];
	allowWrite: string[];
	denyWrite: string[];
}

/** Platform options for the sandbox implementation. */
export interface SandboxOptions {
	/** Linux: bubblewrap binary to use (see scripts/setup-ubuntu-bwrap.sh). */
	bwrapPath?: string;
	/** Decides HTTP requests in inspection mode. Without it, requests are decided by the connection judge. */
	requestJudge?: RequestJudge;
	/** PEM files with certificate authorities of review targets or of a TLS-inspecting organization proxy. */
	targetCaCerts?: string[];
	/** Decides tunnels the inspecting proxy cannot read (needs the opaque-tunnel patch). Without it all are refused. */
	tunnelJudge?: TunnelJudge;
}

// ── target certificate authorities ──────────────────────────────

const trustedCaFiles = new Set<string>();

/**
 * Trust extra certificate authorities in this process, so the inspecting proxy can verify review
 * targets whose certificates the system does not know. Returns a reason when that is not possible.
 */
export function trustTargetCas(paths: string[] | undefined): string | undefined {
	const fresh = (paths ?? []).filter((p) => !trustedCaFiles.has(p));
	if (!fresh.length) return undefined;
	const api = tls as unknown as { setDefaultCACertificates?: (certs: string[]) => void; getCACertificates?: (type: string) => string[] };
	if (!api.setDefaultCACertificates || !api.getCACertificates)
		return `targetCaCerts needs Node 22.19 or newer (this is ${process.version}); alternatively start opencode with NODE_EXTRA_CA_CERTS=<file>`;
	const pems: string[] = [];
	for (const path of fresh) {
		let text: string;
		try {
			text = readFileSync(path, "utf8");
		} catch (error) {
			return `targetCaCerts: cannot read ${path} (${(error as Error).message})`;
		}
		const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
		if (!blocks) return `targetCaCerts: ${path} contains no PEM certificate`;
		pems.push(...blocks);
	}
	try {
		api.setDefaultCACertificates([...api.getCACertificates("default"), ...pems]);
	} catch (error) {
		return `targetCaCerts: ${(error as Error).message}`;
	}
	for (const p of fresh) trustedCaFiles.add(p);
	return undefined;
}

// ── runtime patch state ─────────────────────────────────────────

export const SRT_PATCH_MARKER = "opencode-security patch";

/**
 * Whether the sandbox runtime carries opencode-security's patch that sends inspected HTTPS through the
 * organization proxy (scripts/patch-srt.mjs). Without it, inspected HTTPS connects directly.
 */
export function attributionPatched(): boolean {
	try {
		const entry = createRequire(import.meta.url).resolve("@anthropic-ai/sandbox-runtime");
		return readFileSync(join(dirname(entry), "sandbox", "sandbox-manager.js"), "utf8").includes("opencode-security attribution");
	} catch {
		return false;
	}
}

/** Whether the runtime asks opencode-security about tunnels it cannot read in inspection mode (docs/DESIGN.md §28.5). */
export function tunnelPatched(): boolean {
	try {
		const entry = createRequire(import.meta.url).resolve("@anthropic-ai/sandbox-runtime");
		return readFileSync(join(dirname(entry), "sandbox", "http-proxy.js"), "utf8").includes("opencode-security opaque-tunnel");
	} catch {
		return false;
	}
}

export function upstreamInspectionPatched(): boolean {
	try {
		const entry = createRequire(import.meta.url).resolve("@anthropic-ai/sandbox-runtime");
		return readFileSync(join(dirname(entry), "sandbox", "tls-terminate-proxy.js"), "utf8").includes(SRT_PATCH_MARKER);
	} catch {
		return false;
	}
}

/** Where scripts/setup-ubuntu-bwrap.sh installs the dedicated bubblewrap copy. */
export const DEDICATED_BWRAP_PATH = "/usr/local/lib/opencode-security/bwrap";

/** The bubblewrap to use on Linux: the configured one, else the dedicated copy when installed. */
export function chooseBwrapPath(configured: string | undefined, platform = process.platform, exists: (p: string) => boolean = existsSync): string | undefined {
	if (platform !== "linux") return undefined;
	if (configured) return configured;
	return exists(DEDICATED_BWRAP_PATH) ? DEDICATED_BWRAP_PATH : undefined;
}

/** Turn known low-level sandbox failures into a reason the user can act on. */
export function explainSandboxFailure(detail: string): string {
	if (/nested userns is capability-restricted|setgroups.*Permission denied|bwrap: setting up uid map: Permission denied|No permissions to create new namespace/i.test(detail))
		return `the OS blocks the user namespaces the Linux sandbox needs (Ubuntu 24.04+ AppArmor restriction on unprivileged user namespaces, including its bwrap-userns-restrict profile): ${detail.trim().split("\n").pop()}`;
	return detail;
}

export interface UpstreamProxy {
	http?: string;
	https?: string;
	noProxy?: string;
}

export interface SandboxExecOptions {
	onData: (data: Buffer) => void;
	signal?: AbortSignal;
	timeout?: number;
	env?: NodeJS.ProcessEnv;
}
export type LocalRunner = (command: string, cwd: string, options: SandboxExecOptions) => Promise<{ exitCode: number | null }>;

/**
 * Wraps a command of the browser (docs/DESIGN.md §26) for this sandbox: the browser's file
 * configuration and its exception (macOS: a Mach service registration; Linux: Unix sockets).
 */
export type BrowserWrap = (command: string, fs: SandboxFs, commandId: string) => Promise<string>;

/** Proxy address and credentials that attribute a process outside the sandbox to `commandId`. */
export interface ProxyCredentials {
	server: string;
	username: string;
	password: string;
}

export interface CommandSandbox {
	/** Start the proxy and sandbox support. Throws with a readable reason when unavailable. */
	start(judge: NetJudge, upstream?: UpstreamProxy, options?: SandboxOptions): Promise<void>;
	/** Replace the judge (a new run in the same process). */
	setJudge(judge: NetJudge): void;
	/** True while the proxy reads HTTP requests (inspection mode). */
	inspecting(): boolean;
	/** Prove that direct connections and writes are blocked and the proxy works. Returns a reason on failure. */
	selfTest(): Promise<string | undefined>;
	/**
	 * Run a command inside the sandbox through the given local runner. `refused` lists proxy refusals
	 * of this command. `inspect` is the mode the policy needs: when it differs from the current one the
	 * proxy restarts first, after running commands finish; if inspection cannot start the call throws.
	 */
	exec(command: string, cwd: string, fs: SandboxFs, options: SandboxExecOptions, run: LocalRunner, inspect?: boolean): Promise<{ exitCode: number | null; refused: string[] }>;
	stop(): Promise<void>;
	/**
	 * Directory for the browser's Unix sockets (docs/DESIGN.md §26.5). On macOS sockets under it are
	 * allowed for every command; on Linux browser wraps may use any Unix socket.
	 */
	browserRoot(): string | undefined;
	/**
	 * Bring the proxy into the mode the policy needs and run `fn` while that mode holds; `fn` counts as
	 * a running command, so a mode switch waits for it. Browser commands run through this. With
	 * `hold` (what holds the mode, for example "the user's login window"), `fn` may run for minutes:
	 * until it returns, commands that need the other mode fail at once with a reason instead of waiting.
	 */
	withMode<T>(inspect: boolean, fn: (wrap: BrowserWrap) => Promise<T>, hold?: string): Promise<T>;
	/** Called before the proxy restarts (mode switch): processes that outlive commands must stop. */
	onBeforeRestart(hook: (wrap: BrowserWrap) => Promise<void>): () => void;
	/**
	 * Let the process attributed to `commandId` reach destinations no rule covers, and collect them.
	 * Returns undefined when the runtime cannot tell connections apart (attribution patch missing).
	 */
	observe(commandId: string): { hosts(): ObservedHost[]; stop(): void } | undefined;
	/** Collect proxy refusals attributed to `commandId` as they happen (long-running processes). */
	watch(commandId: string): { lines(): string[]; stop(): void };
	/** SHA-256 of the SPKI of the proxy's TLS-terminating CA (inspection mode), base64. */
	tlsCaSpki(): string | undefined;
	/** Credentials for a process outside the sandbox that should use the proxy (the user's login browser). */
	proxyCredentials(commandId: string): ProxyCredentials | undefined;
	/**
	 * Self-tests only: loopback ports of opencode-security's own test servers that the proxy allows or refuses
	 * regardless of the policy. Returns the function that removes them.
	 */
	testPorts(allow: number[], deny: number[]): () => void;
}

/** macOS: the Mach service Chromium registers at start; srt has no option for registrations (spikes/REPORT.md S8-2). */
export const CHROMIUM_MACH_RULE =
	'(allow mach-register (global-name-prefix "org.chromium.Chromium.MachPortRendezvousServer."))\n(allow mach-lookup (global-name-prefix "org.chromium.Chromium.MachPortRendezvousServer."))\n';
/** Line of srt's Seatbelt profile before which the browser's rule is inserted. */
export const MACH_RULE_ANCHOR = "; POSIX IPC - shared memory";

/** Insert the browser's Mach rule into a wrapped macOS command. Throws when the profile has changed shape. */
export function withChromiumMachRule(wrapped: string): string {
	const at = wrapped.indexOf(MACH_RULE_ANCHOR);
	if (at < 0) throw new Error("the sandbox profile does not have the expected shape (opencode-security cannot add the browser's Mach rule); the sandbox runtime version may have changed");
	return wrapped.slice(0, at) + CHROMIUM_MACH_RULE + wrapped.slice(at);
}

/**
 * Prepended to every sandboxed command. srt exempts loopback and private ranges from the proxy via
 * NO_PROXY, which would make in-scope local targets unreachable (direct connections are blocked);
 * Node's fetch and Java skip proxies for local hosts unless told otherwise (spikes/REPORT.md S6).
 */
/** Node for the relay command: this process's node, unless it runs as a compiled binary (opencode's Bun). */
function nodeForTools(): string {
	return /^node(\.exe)?$/i.test(process.execPath.split("/").pop() ?? "") ? process.execPath : "node";
}

export const SANDBOX_PRELUDE =
	'mkdir -p "${TMPDIR:-/tmp}" 2>/dev/null; unset NO_PROXY no_proxy; export NODE_USE_ENV_PROXY=1; export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Dhttp.nonProxyHosts= -Dhttps.nonProxyHosts="\n';

// ── upstream (organization) proxy ───────────────────────────────

const redact = (url: string) => url.replace(/\/\/[^/@]*@/, "//***@");

/**
 * Work out which upstream proxy the sandbox proxy must chain through. srt chains only through HTTP or
 * HTTPS proxies and does not read ALL_PROXY, so ALL_PROXY=http://... is passed explicitly and a SOCKS
 * proxy is reported as a problem.
 */
export function resolveUpstream(
	env: NodeJS.ProcessEnv,
	configured?: UpstreamProxy,
): { upstream?: UpstreamProxy; description?: string; problem?: string } {
	const pick = (...keys: string[]) => keys.map((k) => env[k]).find((v) => typeof v === "string" && v.trim())?.trim();
	const noProxy = configured?.noProxy ?? pick("NO_PROXY", "no_proxy");
	const http = configured?.http ?? pick("HTTP_PROXY", "http_proxy");
	const https = configured?.https ?? pick("HTTPS_PROXY", "https_proxy");
	const all = configured ? undefined : pick("ALL_PROXY", "all_proxy");
	const scheme = (u: string) => (/^([a-z][a-z0-9+.-]*):\/\//i.exec(u)?.[1] ?? "http").toLowerCase();
	const source = configured ? "opencode-security upstreamProxy setting" : "environment";
	for (const [name, value] of [
		["HTTP_PROXY", http],
		["HTTPS_PROXY", https],
	] as const) {
		if (value && !["http", "https"].includes(scheme(value)))
			return { problem: `Upstream proxy not supported: ${name}=${redact(value)} from the ${source} (the sandbox proxy can chain only through HTTP or HTTPS proxies)` };
	}
	if (!http && !https && all) {
		if (!["http", "https"].includes(scheme(all)))
			return {
				problem: `Upstream proxy not supported: ALL_PROXY=${redact(all)} (the sandbox proxy chains only through HTTP or HTTPS proxies set in HTTP_PROXY, HTTPS_PROXY, or the upstreamProxy setting)`,
			};
		return { upstream: { http: all, https: all, ...(noProxy ? { noProxy } : {}) }, description: `${redact(all)} (from ALL_PROXY)${noProxy ? `, no_proxy=${noProxy}` : ""}` };
	}
	if (!http && !https) return {};
	const upstream: UpstreamProxy = { ...(http ? { http } : {}), ...(https ? { https } : {}), ...(noProxy ? { noProxy } : {}) };
	const description = [http && `http=${redact(http)}`, https && `https=${redact(https)}`, noProxy && `no_proxy=${noProxy}`].filter(Boolean).join(", ");
	return { upstream, description: `${description} (from the ${source})` };
}

// ── srt implementation ──────────────────────────────────────────

type SrtManager = typeof import("@anthropic-ai/sandbox-runtime").SandboxManager;

const PROBE_SCRIPT = `
const net = require("net"), http = require("http"), fs = require("fs");
const [P, D, W, MODE] = process.argv.slice(2);
const direct = () => new Promise((r) => { const s = net.connect(Number(P), "127.0.0.1"); s.on("connect", () => { s.destroy(); r("connected"); }); s.on("error", (e) => r(e.code || "error")); });
const proxy = () => { const u = new URL(process.env.HTTP_PROXY || process.env.http_proxy); return { u, auth: u.username ? { "proxy-authorization": "Basic " + Buffer.from(decodeURIComponent(u.username) + ":" + decodeURIComponent(u.password)).toString("base64") } : {} }; };
const viaProxy = (port, path) => new Promise((r) => {
  let p; try { p = proxy(); } catch { return r("no-proxy-env"); }
  // A dedicated agent: the global one would proxy this request a second time (NODE_USE_ENV_PROXY).
  const q = http.request({ agent: new http.Agent(), host: p.u.hostname, port: p.u.port, path: "http://127.0.0.1:" + port + (path || "/"), headers: { host: "127.0.0.1:" + port, ...p.auth } }, (res) => { let b = ""; res.on("data", (d) => (b += d)); res.on("end", () => r(res.statusCode + ":" + b.trim().slice(0, 60))); });
  q.on("error", (e) => r("error:" + e.code)); q.setTimeout(8000, () => { q.destroy(); r("timeout"); }); q.end();
});
// A raw tunnel the proxy cannot read into: in inspection mode its request must never reach the server.
const tunnel = (port) => new Promise((r) => {
  let p; try { p = proxy(); } catch { return r("no-proxy-env"); }
  const s = net.connect(Number(p.u.port), p.u.hostname); let b = ""; let sent = false;
  const done = (v) => { s.destroy(); r(v); };
  s.on("connect", () => s.write("CONNECT 127.0.0.1:" + port + " HTTP/1.1\\r\\nHost: 127.0.0.1:" + port + "\\r\\n" + (p.auth["proxy-authorization"] ? "Proxy-Authorization: " + p.auth["proxy-authorization"] + "\\r\\n" : "") + "\\r\\n"));
  s.on("data", (d) => { b += d; if (!sent && /^HTTP\\/1\\.[01] 200/.test(b) && b.includes("\\r\\n\\r\\n")) { sent = true; b = ""; s.write("GET /ocsec-tunnel HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n"); } else if (sent && b.includes("ocsec-ok")) done("passed"); });
  s.on("close", () => r(sent ? "closed" : "refused")); s.on("error", () => r("error")); s.setTimeout(5000, () => done("timeout"));
});
let w; try { fs.writeFileSync(W, "x"); w = "written"; } catch (e) { w = e.code || "error"; }
(async () => {
  const out = { direct: await direct(), allowed: await viaProxy(P), denied: await viaProxy(D), write: w };
  if (MODE === "inspect") { out.request = await viaProxy(P, "/ocsec-deny"); out.tunnel = await tunnel(P); }
  console.log("OCSEC-PROBE " + JSON.stringify(out));
})();
`;

/** Path the inspection self-test expects the request judge path to refuse. */
const SELF_TEST_DENY_PATH = "/ocsec-deny";

function listen(server: Server): Promise<number> {
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => resolve((server.address() as { port: number }).port));
	});
}

function runBash(command: string, timeoutMs: number): Promise<string> {
	return new Promise((resolve) => {
		const child = spawn("/bin/bash", ["-c", command], { stdio: ["ignore", "pipe", "pipe"] });
		let out = "";
		child.stdout.on("data", (d) => (out += d));
		child.stderr.on("data", (d) => (out += d));
		const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
		child.on("close", () => {
			clearTimeout(timer);
			resolve(out);
		});
		child.on("error", (e) => {
			clearTimeout(timer);
			resolve(`spawn error: ${e.message}`);
		});
	});
}

type SandboxMode = "normal" | "inspect";

type Observations = Map<string, { host: string; port: number | undefined; connects: number; requests: number }>;

function noteObserved(seen: Observations, host: string, port: number | undefined, kind: "connect" | "request"): void {
	const key = `${host.toLowerCase()}:${port ?? ""}`;
	const entry = seen.get(key) ?? { host: host.toLowerCase(), port, connects: 0, requests: 0 };
	if (kind === "connect") entry.connects++;
	else entry.requests++;
	seen.set(key, entry);
}

class SrtSandbox implements CommandSandbox {
	private mgr: SrtManager | undefined;
	private judge: NetJudge = async () => ({ allowed: false, reason: "opencode-security: no policy loaded" });
	private requestJudge: RequestJudge | undefined;
	private upstream: UpstreamProxy | undefined;
	private options: SandboxOptions = {};
	private mode: SandboxMode = "normal";
	private inspectFailure: string | undefined;
	private running = 0;
	private browserLeases: Lease[] = [];
	private idleWaiters: Array<() => void> = [];
	private switching: Promise<string | undefined> | undefined;
	private readonly testAllow = new Set<number>();
	private readonly testDeny = new Set<number>();
	/** Last configuration given to srt; browser wraps on Linux add Unix sockets to it for one wrap. */
	private config: Record<string, any> | undefined;
	/** Wraps are serialized: a browser wrap on Linux changes srt's configuration for its duration. */
	private wrapChain: Promise<unknown> = Promise.resolve();
	private browserDir: string | undefined;
	/** ssh, scp, sftp and ocsec-connect through the proxy (docs/DESIGN.md §28.3); first in every command's PATH. */
	private toolsDir: string | undefined;
	private readonly restartHooks = new Set<(wrap: BrowserWrap) => Promise<void>>();
	private readonly watchers = new Map<string, string[]>();
	private seenViolations = 0;
	private unsubscribe: (() => void) | undefined;
	private encode: ((command: string) => string) | undefined;
	private username: ((encoded: string) => string) | undefined;

	setJudge(judge: NetJudge): void {
		this.judge = judge;
	}

	inspecting(): boolean {
		return !!this.mgr && this.mode === "inspect";
	}

	async start(judge: NetJudge, upstream?: UpstreamProxy, options: SandboxOptions = {}): Promise<void> {
		this.judge = judge;
		if (options.requestJudge) this.requestJudge = options.requestJudge;
		if (this.mgr) return;
		let mod: typeof import("@anthropic-ai/sandbox-runtime");
		try {
			mod = await import("@anthropic-ai/sandbox-runtime");
		} catch (error) {
			throw new Error(`the sandbox runtime package could not be loaded (${(error as Error).message})`);
		}
		const mgr = mod.SandboxManager;
		if (!mgr.isSupportedPlatform()) throw new Error(`sandboxing is not supported on this platform (${process.platform})`);
		const deps = mgr.checkDependencies();
		if (options.bwrapPath && !existsSync(options.bwrapPath)) throw new Error(`bubblewrap not found at ${options.bwrapPath} (sandboxBwrapPath)`);
		if (deps.errors.length) throw new Error(`missing sandbox dependencies: ${deps.errors.join("; ")}`);
		const caProblem = trustTargetCas(options.targetCaCerts);
		if (caProblem) throw new Error(caProblem);
		this.upstream = upstream;
		this.options = options;
		// A short path: Unix socket paths are limited to about 100 bytes, and os.tmpdir() is long on macOS.
		this.browserDir = mkdtempSync(join(realpathSync(existsSync("/tmp") ? "/tmp" : tmpdir()), "ocsec-b-"));
		this.toolsDir = mkdtempSync(join(realpathSync(existsSync("/tmp") ? "/tmp" : tmpdir()), "ocsec-t-"));
		writeNetTools(this.toolsDir, nodeForTools());
		await this.initialize(mgr, "normal");
		this.mgr = mgr;
		try {
			const utils = (await import("@anthropic-ai/sandbox-runtime/dist/sandbox/sandbox-utils.js" as string)) as {
				encodeSandboxedCommand: (c: string) => string;
				proxyUsernameFor: (e: string) => string;
			};
			this.encode = utils.encodeSandboxedCommand;
			this.username = utils.proxyUsernameFor;
		} catch {
			// only the browser features need these; they report their absence
		}
		const store = mgr.getSandboxViolationStore();
		this.seenViolations = store.getTotalCount();
		this.unsubscribe = store.subscribe((all: Array<{ line?: string; encodedCommand?: string }>) => {
			const total = store.getTotalCount();
			const fresh = all.slice(-Math.max(0, Math.min(all.length, total - this.seenViolations)));
			this.seenViolations = total;
			for (const v of fresh) {
				const list = v.encodedCommand ? this.watchers.get(v.encodedCommand) : undefined;
				if (list && /network-outbound|http-request|socks-tunnel/.test(String(v.line ?? ""))) list.push(String(v.line));
			}
		});
	}

	/** Start srt's proxy in the given mode. The options that differ between modes are fixed at this point. */
	private async initialize(mgr: SrtManager, mode: SandboxMode): Promise<void> {
		const deny = (reason: string) => (mgr.askCallbackDenyReason ? { allow: false as const, reason } : false);
		const local = (host: unknown) => ["127.0.0.1", "localhost", "::1", "[::1]"].includes(String(host).toLowerCase());
		const inspection =
			mode === "inspect"
				? {
						tlsTerminate: this.options.targetCaCerts?.length ? { extraCaCertPaths: this.options.targetCaCerts } : {},
						refuseOpaqueTunnels: true,
						// Paths reach the target exactly as the command spelled them; the request judge weighs every reading.
						ambiguousRequestTarget: "asSpelled",
						filterRequest: Object.assign(async (request: Request, info?: { target?: { host: string; port: number }; requestTarget?: string; rawHeaders?: string[]; encodedCommand?: string }) => {
							const refuse = (reason: string) => ({ action: "deny" as const, reason: `[opencode-security policy] ${reason}. This is a opencode-security decision, not the target's response.` });
							try {
								const url = new URL(request.url);
								const host = info?.target?.host ?? url.hostname;
								const port = info?.target?.port ?? (Number(url.port) || (url.protocol === "https:" ? 443 : 80));
								const target = info?.requestTarget ?? `${url.pathname}${url.search}`;
								if (local(host) && (this.testAllow.has(port) || this.testDeny.has(port)))
									return target.startsWith(SELF_TEST_DENY_PATH) || this.testDeny.has(port) ? refuse("opencode-security sandbox self-test") : { action: "allow" as const };
								const header = (name: string) => {
									const raw = info?.rawHeaders ?? [];
									const values: string[] = [];
									for (let i = 0; i + 1 < raw.length; i += 2) if (raw[i]!.toLowerCase() === name) values.push(raw[i + 1]!);
									return values;
								};
								const headerHost = header("host")[0]?.trim().replace(/:\d+$/, "").replace(/^\[(.*)\]$/, "$1").toLowerCase();
								const overrides = ["x-http-method-override", "x-http-method", "x-method-override"].flatMap(header).map((m) => m.trim().toUpperCase()).filter(Boolean);
								const info2: HttpRequestInfo = {
									host,
									port,
									method: request.method,
									target,
									...(headerHost && headerHost !== String(host).toLowerCase() ? { headerHost } : {}),
									...(overrides.length ? { overrideMethods: overrides } : {}),
								};
								const observer = this.observerOf(info?.encodedCommand);
								const context = observer ? { observe: true } : undefined;
								const v = this.requestJudge ? await this.requestJudge(info2, context) : await this.judge(host, port, context);
								if (v.allowed && v.observed && observer) noteObserved(observer, String(host), port, "request");
								return v.allowed ? { action: "allow" as const } : refuse(v.reason);
							} catch (error) {
								return refuse(`policy check failed: ${(error as Error).message}`);
							}
						}, {
							// Read by the opaque-tunnel patch (docs/DESIGN.md §28.5): a tunnel the proxy cannot read, with its first bytes.
							decideOpaqueTunnel: async ({ host, port, head }: { host: string; port: number; head: Uint8Array }) => {
								if (local(host) && (this.testAllow.has(port) || this.testDeny.has(port))) return { allow: false, reason: "opencode-security sandbox self-test" };
								const judge = this.options.tunnelJudge;
								if (!judge) return undefined;
								try {
									const v = await judge(String(host), Number(port), head ?? new Uint8Array());
									return v.allowed ? { allow: true } : { allow: false, reason: `opencode-security policy: ${v.reason}` };
								} catch (error) {
									return { allow: false, reason: `opencode-security policy: tunnel check failed: ${(error as Error).message}` };
								}
							},
						}),
					}
				: {};
		const config = {
			...(this.options.bwrapPath ? { bwrapPath: this.options.bwrapPath } : {}),
			network: {
				allowedDomains: [],
				deniedDomains: [],
				allowLocalBinding: false,
				// The browser's sockets (docs/DESIGN.md §26.5). Path-bound on macOS; Linux allows Unix sockets per browser wrap.
				...(process.platform === "darwin" && this.browserDir ? { allowUnixSockets: [this.browserDir] } : {}),
				...(this.upstream ? { parentProxy: this.upstream } : {}),
				...inspection,
			},
			filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
		};
		this.config = config;
		await mgr.initialize(
			config as never,
			async ({ host, port: rawPort, encodedCommand }: { host: string; port: number | undefined; encodedCommand?: string }) => {
				// srt may hand the port over as a string; the policy compares numbers.
				const port = rawPort === undefined || rawPort === null || (rawPort as unknown) === "" ? undefined : Number(rawPort);
				if (local(host) && port !== undefined && this.testAllow.has(port)) return true;
				if (local(host) && port !== undefined && this.testDeny.has(port)) return deny("opencode-security sandbox self-test");
				try {
					const observer = this.observerOf(encodedCommand);
					const v = await this.judge(host, Number.isFinite(port) ? port : undefined, observer ? { observe: true } : undefined);
					if (v.allowed && v.observed && observer) noteObserved(observer, String(host), Number.isFinite(port) ? port : undefined, "connect");
					return v.allowed ? true : deny(`opencode-security policy: ${v.reason}`);
				} catch (error) {
					return deny(`opencode-security policy check failed: ${(error as Error).message}`);
				}
			},
		);
		if (!(await mgr.waitForNetworkInitialization())) {
			await mgr.reset().catch(() => {});
			throw new Error("the sandbox proxy did not start");
		}
		this.mode = mode;
	}

	/**
	 * Bring the proxy into the mode the policy needs. Waits for running commands (a restart changes
	 * the proxy port under them). Returns a reason when inspection cannot be provided; the proxy then
	 * runs in normal mode, where the judge refuses destinations that have HTTP rules.
	 */
	private async ensureMode(inspect: boolean): Promise<string | undefined> {
		const want: SandboxMode = inspect ? "inspect" : "normal";
		for (;;) {
			while (this.switching) await this.switching;
			const mgr = this.mgr;
			if (!mgr) return "the sandbox is not running";
			if (this.mode === want) return undefined;
			if (want === "inspect" && this.inspectFailure) return this.inspectFailure;
			// A long holder (the user's login window) would make the switch wait for minutes, silently.
			const holder = [...this.holds.values()][0];
			if (holder)
				return `the sandbox proxy cannot switch to ${want === "inspect" ? "HTTP inspection" : "normal"} mode while ${holder} is open (the switch would cut its connections); run it again after that closes`;
			this.switching = (async (): Promise<string | undefined> => {
				if (this.running > 0) await new Promise<void>((resolve) => this.idleWaiters.push(resolve));
				// Processes that outlive one command (the browser) use the proxy port that is about to change.
				for (const hook of [...this.restartHooks]) await hook(this.browserWrap).catch(() => {});
				let failure: string | undefined;
				try {
					await mgr.reset();
					await this.initialize(mgr, want);
					if (want === "inspect") failure = await this.selfTest();
				} catch (error) {
					failure = (error as Error).message;
				}
				if (!failure) return undefined;
				failure = `HTTP request inspection could not start (${failure})`;
				if (want === "inspect") this.inspectFailure = failure;
				try {
					await mgr.reset();
					await this.initialize(mgr, "normal");
				} catch (error) {
					this.mgr = undefined;
					return `${failure}; the sandbox could not be restarted either (${(error as Error).message})`;
				}
				return failure;
			})();
			try {
				return await this.switching;
			} finally {
				this.switching = undefined;
			}
		}
	}

	async selfTest(): Promise<string | undefined> {
		const mgr = this.mgr;
		if (!mgr) return "the sandbox is not started";
		const inspect = this.mode === "inspect";
		const dir = mkdtempSync(join(tmpdir(), "opencode-security-probe-"));
		const seen: string[] = [];
		const ok = createServer((q, r) => {
			seen.push(q.url ?? "");
			r.end("ocsec-ok");
		});
		const other = createServer((_q, r) => r.end("ocsec-should-not-reach"));
		try {
			const [allowPort, denyPort] = await Promise.all([listen(ok), listen(other)]);
			this.testAllow.add(allowPort);
			this.testDeny.add(denyPort);
			const script = join(dir, "probe.cjs");
			const writeTarget = join(dir, "write-probe");
			writeFileSync(script, PROBE_SCRIPT);
			// The same file configuration commands get: everything writable except protected record files.
			writeFileSync(writeTarget, "protected");
			const protectedFile = realpathSync(writeTarget);
			const command = `"${process.execPath}" "${script}" ${allowPort} ${denyPort} "${protectedFile}" ${inspect ? "inspect" : "normal"}`;
			const lease = acquirePlaceholders();
			let out: string;
			try {
				const wrapped = await this.wrap(command, { denyRead: [], allowWrite: ["/"], denyWrite: [protectedFile] }, {});
				out = await runBash(wrapped, 30_000);
				mgr.cleanupAfterCommand();
			} finally {
				lease.release();
			}
			const line = out.split("\n").find((l) => l.startsWith("OCSEC-PROBE "));
			if (!line) return `self-test produced no result: ${explainSandboxFailure(out.trim().slice(-300) || "(no output)")}`;
			const r = JSON.parse(line.slice("OCSEC-PROBE ".length)) as Record<string, string>;
			if (r.write === "written") return "self-test: a write to a protected record file was not blocked";
			if (r.direct === "connected") return "self-test: a direct network connection was not blocked";
			if (!String(r.allowed).startsWith("200:ocsec-ok")) return `self-test: an allowed connection through the sandbox proxy failed (${r.allowed})`;
			if (String(r.denied).startsWith("200")) return "self-test: a denied connection through the sandbox proxy was not blocked";
			if (inspect) {
				if (!String(r.request).startsWith("403") || seen.some((u) => u.startsWith(SELF_TEST_DENY_PATH))) return `self-test: a refused HTTP request was not blocked (${r.request})`;
				if (r.tunnel === "passed" || seen.some((u) => u.startsWith("/ocsec-tunnel"))) return "self-test: a tunnel the proxy cannot read was not refused";
			}
			return undefined;
		} catch (error) {
			return `self-test error: ${(error as Error).message}`;
		} finally {
			this.testAllow.clear();
			this.testDeny.clear();
			ok.close();
			other.close();
			rmSync(dir, { recursive: true, force: true });
		}
	}

	async exec(command: string, cwd: string, fs: SandboxFs, options: SandboxExecOptions, run: LocalRunner, inspect = false): Promise<{ exitCode: number | null; refused: string[] }> {
		const failure = await this.ensureMode(inspect);
		const mgr = this.mgr;
		if (!mgr) throw new Error(`opencode-security: ${failure ?? "the sandbox is not running"}; the command was not run`);
		if (failure) throw new Error(`opencode-security: ${failure}; the command was not run`);
		this.running++;
		const commandId = randomBytes(16).toString("base64url");
		let exitCode: number | null = null;
		const lease = acquirePlaceholders();
		try {
			const wrapped = await this.wrap(command, fs, { signal: options.signal, commandId });
			try {
				exitCode = (await run(wrapped, cwd, options)).exitCode;
			} finally {
				mgr.cleanupAfterCommand();
			}
		} finally {
			lease.release();
			this.running--;
			if (this.running === 0) for (const wake of this.idleWaiters.splice(0)) wake();
		}
		const refused = mgr
			.getSandboxViolationStore()
			.getViolationsForCommand(commandId)
			.map((v: { line?: string }) => String(v.line ?? ""))
			.filter((l: string) => /network-outbound|http-request|socks-tunnel/.test(l));
		return { exitCode, refused: [...new Set<string>(refused)] };
	}

	async stop(): Promise<void> {
		const mgr = this.mgr;
		this.mgr = undefined;
		this.unsubscribe?.();
		this.unsubscribe = undefined;
		if (mgr) await mgr.reset().catch(() => {});
		for (const lease of this.browserLeases.splice(0)) lease.release();
		if (this.browserDir) rmSync(this.browserDir, { recursive: true, force: true });
		if (this.toolsDir) rmSync(this.toolsDir, { recursive: true, force: true });
		this.browserDir = this.toolsDir = undefined;
	}

	/**
	 * Wrap one command. Serialized, because a browser wrap on Linux swaps srt's configuration (adding
	 * Unix sockets) for its duration and no other wrap may see that configuration.
	 */
	private wrap(command: string, fs: SandboxFs, opts: { signal?: AbortSignal; commandId?: string; browser?: boolean }): Promise<string> {
		const job = this.wrapChain.catch(() => {}).then(async () => {
			const mgr = this.mgr;
			if (!mgr) throw new Error("the sandbox is not running");
			const swap = opts.browser && process.platform === "linux" && this.config;
			if (swap) mgr.updateConfig({ ...this.config, network: { ...this.config!.network, allowAllUnixSockets: true } } as never);
			try {
				const ids = opts.commandId ? { commandId: opts.commandId, commandText: command } : undefined;
				const wrapped: string = await mgr.wrapWithSandbox(SANDBOX_PRELUDE + (this.toolsDir ? netToolsPrelude(this.toolsDir) : "") + command, undefined, { filesystem: fs } as never, opts.signal, ids as never);
				return opts.browser && process.platform === "darwin" ? withChromiumMachRule(wrapped) : wrapped;
			} finally {
				if (swap) mgr.updateConfig(this.config as never);
			}
		});
		this.wrapChain = job;
		return job;
	}

	// A browser wrap lives as long as the browser, which is not told when it ends: its lease is held until the sandbox stops.
	private readonly browserWrap: BrowserWrap = (command, fs, commandId) => {
		this.browserLeases.push(acquirePlaceholders());
		return this.wrap(command, fs, { commandId, browser: true });
	};

	browserRoot(): string | undefined {
		return this.mgr ? this.browserDir : undefined;
	}

	async withMode<T>(inspect: boolean, fn: (wrap: BrowserWrap) => Promise<T>, hold?: string): Promise<T> {
		const failure = await this.ensureMode(inspect);
		if (!this.mgr) throw new Error(`opencode-security: ${failure ?? "the sandbox is not running"}`);
		if (failure) throw new Error(`opencode-security: ${failure}`);
		this.running++;
		const holdId = hold ? ++this.holdSeq : 0;
		if (hold) this.holds.set(holdId, hold);
		try {
			return await fn(this.browserWrap);
		} finally {
			if (hold) this.holds.delete(holdId);
			this.running--;
			if (this.running === 0) for (const wake of this.idleWaiters.splice(0)) wake();
		}
	}

	onBeforeRestart(hook: (wrap: BrowserWrap) => Promise<void>): () => void {
		this.restartHooks.add(hook);
		return () => this.restartHooks.delete(hook);
	}

	private readonly observers = new Map<string, Observations>();
	/** Long holders of the proxy mode (withMode with hold), by id. */
	private readonly holds = new Map<number, string>();
	private holdSeq = 0;

	private observerOf(encodedCommand: string | undefined): Observations | undefined {
		return encodedCommand ? this.observers.get(encodedCommand) : undefined;
	}

	observe(commandId: string): { hosts(): ObservedHost[]; stop(): void } | undefined {
		if (!this.mgr || !this.encode || !attributionPatched()) return undefined;
		const key = this.encode(commandId);
		const seen: Observations = new Map();
		this.observers.set(key, seen);
		return {
			hosts: () =>
				[...seen.values()].map((o) => ({ host: o.host, ...(o.port !== undefined ? { port: o.port } : {}), count: Math.max(o.connects, o.requests), ...(o.connects === 0 ? { requestsOnly: true } : {}) })),
			stop: () => this.observers.delete(key),
		};
	}

	watch(commandId: string): { lines(): string[]; stop(): void } {
		const key = this.encode ? this.encode(commandId) : Buffer.from(commandId).toString("base64");
		const list: string[] = [];
		this.watchers.set(key, list);
		return { lines: () => [...list], stop: () => this.watchers.delete(key) };
	}

	tlsCaSpki(): string | undefined {
		const ca = (this.mgr as unknown as { getMitmCA?: () => { certPath?: string } | undefined } | undefined)?.getMitmCA?.();
		if (!ca?.certPath || this.mode !== "inspect") return undefined;
		try {
			return spkiHash(readFileSync(ca.certPath, "utf8"));
		} catch {
			return undefined;
		}
	}

	testPorts(allow: number[], deny: number[]): () => void {
		for (const p of allow) this.testAllow.add(p);
		for (const p of deny) this.testDeny.add(p);
		return () => {
			for (const p of allow) this.testAllow.delete(p);
			for (const p of deny) this.testDeny.delete(p);
		};
	}

	proxyCredentials(commandId: string): ProxyCredentials | undefined {
		const mgr = this.mgr as unknown as { getProxyPort(): number | undefined; getProxyAuthToken(): string | undefined } | undefined;
		const port = mgr?.getProxyPort();
		const token = mgr?.getProxyAuthToken();
		if (!port || !this.encode || !this.username) return undefined;
		return { server: `http://localhost:${port}`, username: this.username(this.encode(commandId)), password: token ?? "" };
	}
}

/** SHA-256 of a certificate's public key (SPKI DER), base64: what Chromium's --ignore-certificate-errors-spki-list takes. */
export function spkiHash(certPem: string): string {
	const der = new X509Certificate(certPem).publicKey.export({ type: "spki", format: "der" });
	return createHash("sha256").update(der).digest("base64");
}

export function createSandbox(): CommandSandbox {
	return new SrtSandbox();
}
