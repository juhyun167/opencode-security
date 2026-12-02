// One headless browser for one worker (docs/DESIGN.md §26.3): the playwright-cli daemon runs inside the
// sandbox as a long-lived process that the worker's sandbox host owns, and each browser command is a
// playwright-cli client run in its own sandbox wrap. Commands are serialized.
//
// The daemon stops when the worker ends, after an idle period, and before the sandbox proxy restarts
// (a policy change that switches HTTP inspection on or off changes the proxy's port and credentials).
// Except for an explicit close, cookies and storage are saved before it stops and restored when the
// next command starts it again.
import { type ChildProcess, execFile, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { refusalNote } from "../sandbox/bash.ts";
import type { BrowserWrap, CommandSandbox, SandboxFs } from "../sandbox/runtime.ts";
import { type CommandPolicy, defaultCommandPolicy, parseCommand } from "./commands.ts";
import { type PlaywrightCore, playwrightCore } from "./install.ts";

export const LAUNCHER = join(dirname(fileURLToPath(import.meta.url)), "launcher.cjs");
/** Marks notes from opencode-security in browser results. */
export const BROWSER_NOTE = "[opencode-security browser]";
const MAX_OUTPUT = 40_000;
const START_TIMEOUT_MS = 45_000;
const STATE_FILE = "saved-state.json";

export interface BrowserSessionOptions {
	/** playwright-cli session name. */
	name: string;
	/** Where screenshots, snapshots, traces, and other files of the session go; relative file names resolve here. */
	outputDir: string;
	/** The sandbox to run in; undefined only when the user accepted running the review without it. */
	sandbox?: CommandSandbox;
	/** Whether the policy in force needs HTTP inspection (the proxy mode the browser must run in). */
	inspect: () => boolean;
	commandTimeoutMs: number;
	idleTimeoutMs: number;
	/** Node binary for the daemon and client. */
	node?: string;
	commandPolicy?: CommandPolicy;
	core?: PlaywrightCore;
}

interface Daemon {
	child: ChildProcess;
	commandId: string;
	inspect: boolean;
	watch: { lines(): string[]; stop(): void } | undefined;
	exited: Promise<void>;
	log: string;
}

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
const ANSI = /\u001b\[[0-9;]*m/g;

export class BrowserSession {
	private readonly opts: BrowserSessionOptions;
	private readonly core: PlaywrightCore;
	private readonly runtimeDir: string;
	private chain: Promise<unknown> = Promise.resolve();
	private daemon: Daemon | undefined;
	private daemonOptions: Record<string, unknown> = {};
	/** Why the daemon was stopped with its state saved; the next start restores the state. */
	private suspended: string | undefined;
	private idleTimer: ReturnType<typeof setTimeout> | undefined;
	private readonly unhook: (() => void) | undefined;
	private disposed = false;
	private readonly onExit = () => this.killNow();

	constructor(opts: BrowserSessionOptions) {
		this.opts = opts;
		const core = opts.core ?? playwrightCore();
		if (!core) throw new Error("@playwright/cli is not installed in the opencode-security package");
		this.core = core;
		const parent = opts.sandbox?.browserRoot() ?? realpathSync(existsSync("/tmp") ? "/tmp" : process.env.TMPDIR ?? "/tmp");
		// A directory of its own: two sessions must never share sockets or session files.
		const own = join(parent, opts.name);
		this.runtimeDir = !opts.sandbox?.browserRoot() ? mkdtempSync(join(parent, "ocsec-b-")) : existsSync(own) ? mkdtempSync(`${own}-`) : own;
		for (const d of ["s", "d", "r", "t"]) mkdirSync(join(this.runtimeDir, d), { recursive: true, mode: 0o700 });
		mkdirSync(opts.outputDir, { recursive: true });
		this.unhook = opts.sandbox?.onBeforeRestart((wrap) => this.suspendWith(wrap, "the sandbox proxy restarted because the policy switched HTTP inspection on or off"));
		process.once("exit", this.onExit);
	}

	/** Run one browser command (the tool's argument list). Returns the text for the worker. */
	run(args: unknown, signal?: AbortSignal): Promise<string> {
		const parsed = parseCommand(args, this.opts.commandPolicy ?? defaultCommandPolicy());
		const job = this.chain.catch(() => {}).then(() => this.execute(parsed, signal));
		this.chain = job;
		return job;
	}

	private async execute(parsed: ReturnType<typeof parseCommand>, signal?: AbortSignal): Promise<string> {
		if (this.disposed) throw new Error("the browser session has ended");
		this.clearIdle();
		try {
			if (parsed.kind === "help") return await this.help(parsed.args);
			return await this.withMode(async (wrap) => {
				if (parsed.kind === "close") {
					const was = !!this.daemon;
					await this.stopDaemon(wrap, false);
					this.suspended = undefined;
					rmSync(join(this.runtimeDir, STATE_FILE), { force: true });
					return was ? "Browser closed. Cookies and storage were discarded." : "The browser was not open.";
				}
				const notes: string[] = [];
				if (parsed.kind === "open") {
					await this.stopDaemon(wrap, false);
					this.suspended = undefined;
					rmSync(join(this.runtimeDir, STATE_FILE), { force: true });
					this.daemonOptions = { ...(parsed.mobile ? { mobile: true } : {}), ...(parsed.device ? { device: parsed.device } : {}) };
					await this.startDaemon(wrap);
					const out = await this.client(wrap, [...parsed.output, "goto", parsed.url ?? "about:blank"], signal);
					return this.finish(out, [], 0);
				}
				const inspect = this.opts.inspect();
				if (this.daemon && this.daemon.inspect !== inspect) await this.suspendWith(wrap, "the policy switched HTTP inspection on or off");
				if (!this.daemon) {
					await this.startDaemon(wrap);
					if (this.suspended) {
						const reason = this.suspended;
						this.suspended = undefined;
						const state = join(this.runtimeDir, STATE_FILE);
						if (existsSync(state)) {
							await this.client(wrap, ["state-load", state]);
							rmSync(state, { force: true });
							notes.push(`${BROWSER_NOTE} The browser was restarted (${reason}). Open pages and tabs were closed; cookies and storage were restored. Navigate again before continuing.`);
						} else notes.push(`${BROWSER_NOTE} The browser was restarted (${reason}); its earlier state could not be saved. Log in again if needed.`);
					}
				}
				const before = this.daemon?.watch?.lines().length ?? 0;
				const out = await this.client(wrap, parsed.args, signal);
				return this.finish(out, notes, before);
			});
		} finally {
			this.armIdle();
		}
	}

	private finish(out: { text: string; timedOut: boolean }, notes: string[], refusalsBefore: number): string {
		const refused = this.daemon?.watch?.lines().slice(refusalsBefore) ?? [];
		const parts = [...notes, this.present(out.text)];
		if (out.timedOut) parts.push(`${BROWSER_NOTE} The command did not finish within ${Math.round(this.opts.commandTimeoutMs / 1000)} s and was stopped. The page may still be loading; check it with snapshot.`);
		if (refused.length) parts.push(refusalNote([...new Set(refused)]));
		return parts.filter(Boolean).join("\n\n");
	}

	/** Output for the model: no color codes, file links as absolute paths, bounded length. */
	private present(text: string): string {
		let out = text.replace(ANSI, "").trim();
		out = out.replace(/\]\(((?!https?:|file:|about:|data:|#)[^)\s]+)\)/g, (_m, p: string) => `](${isAbsolute(p) ? p : resolve(this.opts.outputDir, p)})`);
		out = out.replace(/^(- [^:\n]+: )(\.{1,2}\/\S+)$/gm, (_m, head: string, p: string) => `${head}${resolve(this.opts.outputDir, p)}`);
		if (out.length > MAX_OUTPUT) out = `${out.slice(0, MAX_OUTPUT)}\n${BROWSER_NOTE} Output truncated at ${MAX_OUTPUT} characters; use find, snapshot <ref>, or --filename to narrow it.`;
		return out || "(no output)";
	}

	private withMode<T>(fn: (wrap: BrowserWrap) => Promise<T>): Promise<T> {
		const sandbox = this.opts.sandbox;
		if (!sandbox) return fn(async (command) => command);
		return sandbox.withMode(this.opts.inspect(), fn);
	}

	private fs(): SandboxFs {
		return { denyRead: [], allowWrite: [this.runtimeDir, this.opts.outputDir], denyWrite: [] };
	}

	private env(extra: Record<string, string> = {}): string {
		const vars: Record<string, string> = {
			PWTEST_SOCKETS_DIR: join(this.runtimeDir, "s"),
			PWTEST_DAEMON_SESSION_DIR: join(this.runtimeDir, "d"),
			PWTEST_SERVER_REGISTRY: join(this.runtimeDir, "r"),
			TMPDIR: join(this.runtimeDir, "t"),
			NO_UPDATE_NOTIFIER: "1",
			...extra,
		};
		return `export ${Object.entries(vars).map(([k, v]) => `${k}=${shq(v)}`).join(" ")}; cd ${shq(this.opts.outputDir)}; `;
	}

	private node(): string {
		return this.opts.node ?? process.execPath;
	}

	private async startDaemon(wrap: BrowserWrap): Promise<void> {
		const commandId = randomBytes(16).toString("base64url");
		const options = {
			...this.daemonOptions,
			...(this.opts.inspect() ? { spki: this.opts.sandbox?.tlsCaSpki() } : {}),
			idleTimeoutMs: this.opts.idleTimeoutMs + 120_000,
		};
		const command = `${this.env({ OCSEC_BROWSER: JSON.stringify(options) })}exec ${shq(this.node())} --no-warnings ${shq(LAUNCHER)} ${shq(this.runtimeDir)} ${shq(this.opts.name)} ${shq(this.core.daemon)} ${shq(this.opts.outputDir)}`;
		const watch = this.opts.sandbox?.watch(commandId);
		const wrapped = await wrap(command, this.fs(), commandId);
		const child = spawn("/bin/bash", ["-c", wrapped], { detached: true, stdio: ["ignore", "pipe", "pipe"], cwd: this.opts.outputDir });
		const daemon: Daemon = { child, commandId, inspect: this.opts.inspect(), watch, exited: new Promise((r) => child.once("exit", () => r())), log: "" };
		const ready = new Promise<void>((resolveReady, reject) => {
			const timer = setTimeout(() => reject(new Error(`the browser did not start within ${START_TIMEOUT_MS / 1000} s`)), START_TIMEOUT_MS);
			const onData = (d: Buffer) => {
				daemon.log = (daemon.log + d.toString("utf8")).slice(-8000);
				if (daemon.log.includes("Daemon listening on")) {
					clearTimeout(timer);
					resolveReady();
				}
			};
			child.stdout!.on("data", onData);
			child.stderr!.on("data", onData);
			child.once("exit", (code) => {
				clearTimeout(timer);
				reject(new Error(`the browser exited while starting (code ${code})`));
			});
			child.once("error", (e) => {
				clearTimeout(timer);
				reject(e);
			});
		});
		try {
			await ready;
		} catch (error) {
			this.killGroup(child, "SIGKILL");
			watch?.stop();
			const log = daemon.log.replace(ANSI, "").split("\n").filter((l) => l.trim() && !/^\s+-\s+<|^\s+at /.test(l)).slice(-12).join("\n");
			throw new Error(`${(error as Error).message}${log ? `:\n${log}` : ""}`);
		}
		child.once("exit", () => {
			if (this.daemon === daemon) {
				this.daemon = undefined;
				watch?.stop();
			}
		});
		this.daemon = daemon;
	}

	/** Run the playwright-cli client in the session. */
	private client(wrap: BrowserWrap, args: string[], signal?: AbortSignal, timeoutMs = this.opts.commandTimeoutMs): Promise<{ text: string; timedOut: boolean; code: number | null }> {
		return (async () => {
			const command = `${this.env()}exec ${shq(this.node())} --no-warnings ${shq(this.core.client)} ${shq(`-s=${this.opts.name}`)} ${args.map(shq).join(" ")}`;
			const wrapped = await wrap(command, this.fs(), randomBytes(16).toString("base64url"));
			return await new Promise((resolveRun) => {
				const child = spawn("/bin/bash", ["-c", wrapped], { detached: true, stdio: ["ignore", "pipe", "pipe"], cwd: this.opts.outputDir });
				let text = "";
				let timedOut = false;
				const onData = (d: Buffer) => {
					if (text.length < MAX_OUTPUT * 2) text += d.toString("utf8");
				};
				child.stdout!.on("data", onData);
				child.stderr!.on("data", onData);
				const stop = () => this.killGroup(child, "SIGKILL");
				const timer = setTimeout(() => {
					timedOut = true;
					stop();
				}, timeoutMs);
				signal?.addEventListener("abort", stop, { once: true });
				child.once("close", (code) => {
					clearTimeout(timer);
					signal?.removeEventListener("abort", stop);
					resolveRun({ text, timedOut, code });
				});
				child.once("error", (e) => {
					clearTimeout(timer);
					resolveRun({ text: `${text}\n${e.message}`, timedOut, code: null });
				});
			});
		})();
	}

	private help(args: string[]): Promise<string> {
		return new Promise((resolveHelp) => {
			execFile(this.node(), ["--no-warnings", this.core.client, ...args], { env: { ...process.env, NO_UPDATE_NOTIFIER: "1" }, timeout: 15_000, maxBuffer: 1 << 20 }, (_e, stdout, stderr) => {
				const text = `${stdout}${stderr}`
					.replace(/playwright-cli -s=\S+ /g, "playwright-cli ")
					.replace(/Agent skill:.*\n/, "");
				resolveHelp(
					`${this.present(text)}\n\n${BROWSER_NOTE} Pass the command line without "playwright-cli" as args. opencode-security opens the session on the first command; open only to start over (optionally with --mobile or --device), close to end it. attach, install, show, list, and session, profile, and configuration flags are not available.`,
				);
			});
		});
	}

	/** Save cookies and storage, then stop the daemon; the next command restores them. */
	private async suspendWith(wrap: BrowserWrap, reason: string): Promise<void> {
		if (!this.daemon) return;
		await this.stopDaemon(wrap, true);
		this.suspended = reason;
	}

	private async stopDaemon(wrap: BrowserWrap | undefined, save: boolean): Promise<void> {
		const daemon = this.daemon;
		if (!daemon) return;
		if (wrap) {
			if (save) await this.client(wrap, ["state-save", join(this.runtimeDir, STATE_FILE)], undefined, 15_000).catch(() => undefined);
			await this.client(wrap, ["close"], undefined, 8_000).catch(() => undefined);
		}
		this.daemon = undefined;
		daemon.watch?.stop();
		this.killGroup(daemon.child, "SIGTERM");
		const exited = await Promise.race([daemon.exited.then(() => true), new Promise<boolean>((r) => setTimeout(() => r(false), 3000))]);
		if (!exited) this.killGroup(daemon.child, "SIGKILL");
	}

	private killGroup(child: ChildProcess, sig: NodeJS.Signals): void {
		if (!child.pid) return;
		try {
			process.kill(-child.pid, sig);
		} catch {
			try {
				child.kill(sig);
			} catch {
				// already gone
			}
		}
	}

	private killNow(): void {
		if (this.daemon) this.killGroup(this.daemon.child, "SIGKILL");
	}

	private clearIdle(): void {
		if (this.idleTimer) clearTimeout(this.idleTimer);
		this.idleTimer = undefined;
	}

	private armIdle(): void {
		this.clearIdle();
		if (this.disposed || !this.daemon) return;
		this.idleTimer = setTimeout(() => {
			const job = this.chain.catch(() => {}).then(() => (this.daemon ? this.withMode((wrap) => this.suspendWith(wrap, `no browser command for ${Math.round(this.opts.idleTimeoutMs / 1000)} s`)) : undefined));
			this.chain = job.catch(() => {});
		}, this.opts.idleTimeoutMs);
		this.idleTimer.unref?.();
	}

	/** True while the daemon runs. */
	get running(): boolean {
		return !!this.daemon;
	}

	/** Stop the browser and remove the session's runtime files. Idempotent. */
	async dispose(): Promise<void> {
		if (this.disposed) return;
		this.disposed = true;
		this.clearIdle();
		this.unhook?.();
		await this.chain.catch(() => {});
		const daemon = this.daemon;
		if (daemon) {
			const wrap = this.opts.sandbox ? undefined : async (c: string) => c;
			await this.stopDaemon(wrap, false);
		}
		process.removeListener("exit", this.onExit);
		rmSync(this.runtimeDir, { recursive: true, force: true });
	}
}
