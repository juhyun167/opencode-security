// The sandbox host of one actor (the front session or one worker), a Node process started by the plugin
// (docs/DESIGN.md §4.8): one sandbox for the actor's shell commands, whose proxy asks this actor's
// PolicyEnforcer about every connection and records refusals for it.
//
//   node src/sidecar/host.ts <binding.json>
//
// The launcher opencode runs instead of the shell (src/sidecar/shell.ts) sends each command of the
// actor's session over the Unix socket; the command runs in the sandbox and its output goes back.
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Socket } from "node:net";
import { dirname, join } from "node:path";
import { type LoginCheck, loginPlacement, userLogin } from "../browser/login.ts";
import { BrowserSession } from "../browser/session.ts";
import type { LoginRequestOptions } from "./client.ts";
import { type Db, openDb } from "../core/db.ts";
import { controlDir, recordFiles } from "../core/paths.ts";
import { labelOf } from "../core/refs.ts";
import { addEvent } from "../core/store.ts";
import { PolicyEnforcer } from "../policy/enforcer.ts";
import { directNote, isDirectFailure, isStartFailure, refusalNote, startNote, upstreamNote } from "../sandbox/bash.ts";
import { localRunner } from "../sandbox/local.ts";
import { chooseBwrapPath, type CommandSandbox, createSandbox, explainSandboxFailure, type UpstreamProxy } from "../sandbox/runtime.ts";

export interface HostBinding {
	sessionId: string;
	runId: number;
	actor: "planner" | "worker";
	intentId?: number;
	db: string;
	cwd: string;
	artifactDir?: string;
	socket: string;
	/** The process that started this host; the host ends when it does. */
	parentPid?: number;
	/** "disabled": the user accepted this run without the sandbox; the host then serves the browser only. */
	sandbox?: "enforced" | "disabled";
	/** Present when the browser is installed: workers may use it while the policy allows browser.use. */
	browser?: { commandTimeoutSeconds: number; idleTimeoutSeconds: number };
	upstreamProxy?: UpstreamProxy;
	bwrapPath?: string;
	targetCaCerts?: string[];
}

/**
 * One command, as the launcher sends it; one browser command, as the plugin's security_browser tool
 * sends it; or the user's login window (docs/DESIGN.md §26.7), which asks back while it is open.
 */
export interface ExecRequest {
	browser?: unknown;
	login?: LoginRequestOptions;
	command: string;
	cwd: string;
	env: Record<string, string>;
	shell?: string;
}

const UPSTREAM_FAILURE = /(CONNECT tunnel failed, response 502|502 Bad Gateway|Tunnel connection failed: 502|Proxy returns "HTTP\/1\.1 502)/;

export async function startHost(binding: HostBinding): Promise<{ close(): Promise<void>; failure?: string }> {
	let db: Db | undefined;
	try {
		db = openDb(binding.db);
	} catch {
		db = undefined;
	}
	let sandbox: CommandSandbox | undefined;
	const enforcer = new PolicyEnforcer({
		db: () => db,
		runId: () => binding.runId,
		actor: binding.actor,
		...(binding.intentId ? { intentId: binding.intentId } : {}),
		cwd: binding.cwd,
		protectedPaths: [...recordFiles(binding.db), controlDir(binding.cwd)],
		inspecting: () => !!sandbox?.inspecting(),
	});
	// A sandbox that cannot start refuses every command: the user approved this run with the sandbox.
	let failure: string | undefined;
	const unsandboxed = binding.sandbox === "disabled";
	if (!unsandboxed) sandbox = createSandbox();
	try {
		if (!sandbox) throw new Error("skip");
		const bwrapPath = chooseBwrapPath(binding.bwrapPath);
		await sandbox.start(enforcer.judge, binding.upstreamProxy, {
			...(bwrapPath ? { bwrapPath } : {}),
			...(binding.targetCaCerts?.length ? { targetCaCerts: binding.targetCaCerts } : {}),
			requestJudge: enforcer.judgeRequest,
			tunnelJudge: enforcer.judgeTunnel,
		});
		failure = await sandbox.selfTest();
		if (failure) failure = `the sandbox failed its self-test (${failure})`;
	} catch (error) {
		failure = unsandboxed ? "this run has no sandbox" : `the sandbox could not start (${explainSandboxFailure((error as Error).message)})`;
	}
	if (unsandboxed) sandbox = undefined;
	else if (failure) enforcer.recordSandboxFailure(failure);
	else if (db && binding.intentId) {
		try {
			addEvent(db, binding.runId, "worker_sandbox_ready", "system", `${labelOf(db, binding.intentId)}: shell commands run in the sandbox`, binding.intentId);
		} catch {
			// the event is informational
		}
	}

	// One browser per actor, started by its first command (also when several arrive at once).
	let browser: BrowserSession | undefined;
	const browserRun = async (args: unknown, signal: AbortSignal): Promise<string> => {
		if (!binding.browser) throw new Error("opencode-security: the browser is not installed on this machine");
		if (!enforcer.browserAllowed()) throw new Error(`opencode-security: ${enforcer.recordBrowserRefusal()}. The browser cannot be used now; continue with shell commands, or complete as blocked and say what the browser was needed for.`);
		if (!unsandboxed && (failure || !sandbox)) throw new Error(`opencode-security: ${failure ?? "the sandbox is not running"}; the browser was not started`);
		browser ??= new BrowserSession({
			name: `s-${binding.sessionId.slice(-12)}`,
			outputDir: join(binding.artifactDir ?? join(dirname(binding.db), "runs", String(binding.runId)), "browser"),
			...(sandbox ? { sandbox } : {}),
			inspect: () => enforcer.wantsInspection(),
			commandTimeoutMs: binding.browser.commandTimeoutSeconds * 1000,
			idleTimeoutMs: binding.browser.idleTimeoutSeconds * 1000,
			node: process.execPath,
		});
		return browser.run(args, signal);
	};

	// The user's login window: one at a time. It holds the proxy's mode while it is open.
	let loginOpen = false;
	const loginRun = async (opts: LoginRequestOptions, ask: (frame: Record<string, unknown>) => Promise<unknown>): Promise<unknown> => {
		if (loginOpen) throw new Error("another login window is open; wait until it is closed");
		if (!enforcer.browserAllowed()) throw new Error("the policy in force does not allow the browser (browser.use)");
		if (!unsandboxed && (failure || !sandbox)) throw new Error(`${failure ?? "the sandbox is not running"}; the login window was not opened`);
		const placement = loginPlacement(opts.channel, !unsandboxed);
		if (placement.where === "refused") throw new Error(placement.reason);
		loginOpen = true;
		try {
			return await userLogin({
				name: opts.name,
				url: opts.url,
				...(opts.checkUrl ? { checkUrl: opts.checkUrl } : {}),
				dir: opts.dir,
				...(sandbox ? { sandbox } : {}),
				inspect: enforcer.wantsInspection(),
				observe: opts.observe,
				channel: opts.channel,
				timeoutMs: opts.timeoutMs,
				node: process.execPath,
				waitForUser: async () => {
					const a = await ask({ t: "ask", step: "wait" });
					if (a === true) return true;
					return a && typeof a === "object" && typeof (a as { message?: unknown }).message === "string" ? { message: (a as { message: string }).message } : false;
				},
				onCheckFailed: async (check: LoginCheck) => {
					const a = await ask({ t: "ask", step: "check", check });
					return a === "retry" || a === "save" ? a : "cancel";
				},
			});
		} finally {
			loginOpen = false;
		}
	};

	const run = localRunner();
	const serve = (socket: Socket) => {
		let head = "";
		let started = false;
		const abort = new AbortController();
		const send = (frame: Record<string, unknown>) => {
			if (!socket.destroyed) socket.write(`${JSON.stringify(frame)}\n`);
		};
		// Lines after the request: the answers to what the login window asks.
		let waiting: ((line: string | undefined) => void) | undefined;
		const answer = (frame: Record<string, unknown>): Promise<unknown> =>
			new Promise((resolve) => {
				if (socket.destroyed) return resolve(undefined);
				waiting = (line) => {
					waiting = undefined;
					try {
						resolve(line === undefined ? undefined : (JSON.parse(line) as { answer?: unknown }).answer);
					} catch {
						resolve(undefined);
					}
				};
				send(frame);
			});
		socket.on("error", () => abort.abort());
		socket.on("close", () => {
			abort.abort();
			waiting?.(undefined);
		});
		socket.on("data", (chunk) => {
			head += chunk.toString("utf8");
			if (started) {
				for (let nl = head.indexOf("\n"); nl >= 0; nl = head.indexOf("\n")) {
					const line = head.slice(0, nl);
					head = head.slice(nl + 1);
					waiting?.(line);
				}
				return;
			}
			const nl = head.indexOf("\n");
			if (nl < 0) return;
			started = true;
			const first = head.slice(0, nl);
			head = head.slice(nl + 1);
			let req: ExecRequest;
			try {
				req = JSON.parse(first) as ExecRequest;
			} catch {
				send({ t: "x", code: 126, note: "opencode-security: malformed command request" });
				return void socket.end();
			}
			void (async () => {
				if (req.login !== undefined) {
					try {
						send({ t: "r", result: await loginRun(req.login, answer) });
					} catch (error) {
						send({ t: "e", message: (error as Error).message });
					}
					return void socket.end();
				}
				if (req.browser !== undefined) {
					try {
						send({ t: "r", text: await browserRun(req.browser, abort.signal) });
					} catch (error) {
						send({ t: "e", message: (error as Error).message });
					}
					return void socket.end();
				}
				if (failure || !sandbox) {
					enforcer.recordSandboxFailure(failure ?? "the sandbox is not running");
					send({ t: "d", b: Buffer.from(`opencode-security: ${failure}. The command was not run.\n`).toString("base64") });
					send({ t: "x", code: 126 });
					return void socket.end();
				}
				let tail = "";
				const onData = (data: Buffer) => {
					tail = (tail + data.toString("utf8")).slice(-4096);
					send({ t: "d", b: data.toString("base64") });
				};
				const note = (text: string) => send({ t: "d", b: Buffer.from(`\n${text}\n`).toString("base64") });
				try {
					const { exitCode, refused } = await sandbox.exec(req.command, req.cwd, enforcer.sandboxFs(), { onData, signal: abort.signal, env: req.env }, run, enforcer.wantsInspection());
					if (refused.length) note(refusalNote(refused));
					else if (binding.upstreamProxy && UPSTREAM_FAILURE.test(tail)) note(upstreamNote());
					else if (exitCode !== 0 && isStartFailure(tail)) note(startNote());
					else if (isDirectFailure(tail)) note(directNote());
					send({ t: "x", code: exitCode ?? 137 });
				} catch (error) {
					send({ t: "d", b: Buffer.from(`${(error as Error).message}\n`).toString("base64") });
					send({ t: "x", code: 126 });
				}
				socket.end();
			})();
		});
	};

	mkdirSync(dirname(binding.socket), { recursive: true });
	if (existsSync(binding.socket)) rmSync(binding.socket, { force: true });
	const server = createServer(serve);
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(binding.socket, () => resolve());
	});
	return {
		...(failure && !unsandboxed ? { failure } : {}),
		close: async () => {
			await new Promise<void>((resolve) => server.close(() => resolve()));
			rmSync(binding.socket, { force: true });
			await browser?.dispose().catch(() => {});
			await sandbox?.stop().catch(() => {});
			try {
				db?.close();
			} catch {
				// ignore
			}
		},
	};
}

async function main(): Promise<void> {
	const file = process.argv[2];
	if (!file) throw new Error("usage: host.ts <binding.json>");
	const binding = JSON.parse(readFileSync(file, "utf8")) as HostBinding;
	const host = await startHost(binding);
	// One line for the plugin: the host listens (and whether its sandbox works).
	process.stdout.write(`${JSON.stringify({ ready: true, ...(host.failure ? { failure: host.failure } : {}) })}\n`);
	let closing = false;
	const stop = () => {
		if (closing) return;
		closing = true;
		void host.close().finally(() => process.exit(0));
	};
	process.on("SIGTERM", stop);
	process.on("SIGINT", stop);
	// Nothing may outlive opencode: without the plugin no session is bound to this host.
	if (binding.parentPid) {
		const timer = setInterval(() => {
			try {
				process.kill(binding.parentPid!, 0);
			} catch {
				stop();
			}
		}, 2000);
		timer.unref();
	}
	process.stdin.on("end", stop);
	process.stdin.resume();
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
	main().catch((error) => {
		process.stdout.write(`${JSON.stringify({ ready: false, failure: error instanceof Error ? error.message : String(error) })}\n`);
		process.exit(1);
	});
}
