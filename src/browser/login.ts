// The user's own login (docs/DESIGN.md §26.7): a Chromium with a window in which the user logs in, after
// which opencode-security saves the cookies and storage for workers. The model never drives it.
//
// Where it runs depends on the platform (loginPlacement):
// - Linux, downloaded Chromium: inside the planner's OS sandbox, like a worker's browser. Chromium's own
//   sandbox cannot start on distributions that restrict user namespaces (Ubuntu 24.04+), so the OS
//   sandbox is what confines it; if it cannot start there the login is refused.
// - macOS, and Google Chrome on Linux: outside the OS sandbox, because a Chromium with a window cannot
//   start inside it on macOS (spikes/REPORT.md S8-4). Chromium's own sandbox stays on, and the traffic
//   goes through the planner's sandbox proxy under its own id, so the rules of engagement still decide
//   every connection and refusals are recorded. Its sockets live outside the directory the sandbox
//   lets commands reach (S8-9), so no sandboxed command can send it commands.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import type { BrowserWrap, CommandSandbox, ObservedHost } from "../sandbox/runtime.ts";
import { type PlaywrightCore, playwrightCore } from "./install.ts";
import { LAUNCHER } from "./session.ts";

export const LOGIN_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$/;

/** Browser output that means it could not reach a display (X11 or Wayland). */
export const DISPLAY_FAILURE = /Missing X server|\$DISPLAY|cannot open display|Failed to connect to Wayland|XDG_RUNTIME_DIR is invalid|platform failed to initialize/i;

export type LoginPlacement = { where: "sandbox" } | { where: "outside" } | { where: "refused"; reason: string };

/** Where the login browser runs, or why it cannot. */
export function loginPlacement(channel: "chromium" | "chrome", hasSandbox: boolean, platform: NodeJS.Platform = process.platform): LoginPlacement {
	if (platform !== "linux" || channel === "chrome") return { where: "outside" };
	if (hasSandbox) return { where: "sandbox" };
	return {
		where: "refused",
		reason:
			'this run has no sandbox, and on Linux the downloaded Chromium has no protection of its own outside it. Install Google Chrome and set browserLoginChannel to "chrome"',
	};
}

export interface LoginOptions {
	name: string;
	url: string;
	/** Where the saved state goes (<run>/logins). */
	dir: string;
	/** The planner's sandbox, whose proxy the browser uses; undefined when the run has no sandbox. */
	sandbox?: CommandSandbox;
	inspect: boolean;
	/** Let this window reach destinations no rule covers, and report them (deny rules still refuse). */
	observe?: boolean;
	/** "chromium" (downloaded) or "chrome" (installed Google Chrome). */
	channel: "chromium" | "chrome";
	timeoutMs: number;
	/**
	 * Shows the "log in, then choose Done" question; resolves true for Done, false for Cancel, and
	 * { message } when the user reports a problem (e.g. the site answered 429).
	 */
	waitForUser: () => Promise<boolean | { message: string }>;
	/** A page only a logged-in user can open: it is opened in the window after Done, before the state is saved. */
	checkUrl?: string;
	/** The check page was not shown: go back to the window ("retry"), save what is there ("save"), or give up ("cancel"). Without it the state is saved. */
	onCheckFailed?: (check: LoginCheck) => Promise<"retry" | "save" | "cancel">;
	node?: string;
	core?: PlaywrightCore;
}

/** What the window showed when it opened the page only a logged-in user can open. */
export interface LoginCheck {
	/** The page asked for. */
	url: string;
	/** Where the window ended, without query and fragment (they may carry tokens); "" when it could not be read. */
	final_url: string;
	title: string;
	/** The window stayed on the page asked for (a login wall sends the browser elsewhere). */
	passed: boolean;
}

const pagePath = (u: URL) => u.pathname.replace(/\/+$/, "") || "/";

/** Whether a browser that asked for `asked` and ended at `final` was shown that page: the same host, and the same path or one below it. */
export function loginCheckPassed(asked: string, final: string): boolean {
	let a: URL;
	let f: URL;
	try {
		a = new URL(asked);
		f = new URL(final);
	} catch {
		return false;
	}
	if (a.hostname !== f.hostname) return false;
	const want = pagePath(a);
	const got = pagePath(f);
	return got === want || got.startsWith(want === "/" ? "/" : `${want}/`);
}

/** The value of a `--raw eval` of a string expression: playwright-cli prints it as JSON. */
function evalText(text: string): string {
	const line = text.trim().split("\n").pop()?.trim() ?? "";
	try {
		const v = JSON.parse(line);
		return typeof v === "string" ? v : "";
	} catch {
		return /^https?:\/\//.test(line) ? line : "";
	}
}

export interface LoginResult {
	saved: boolean;
	/** The logged-in check, when a check page was given and the user chose Done. */
	check?: LoginCheck;
	/** Path of the saved state. */
	file?: string;
	cookies: Array<{ domain: string; count: number }>;
	origins: number;
	/** Proxy refusals while the user logged in. */
	refused: string[];
	/** With `observe`: destinations no rule covers that the window reached. */
	observed: ObservedHost[];
	/** Where the browser ran. */
	placement: "sandbox" | "outside";
	note?: string;
}

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

export async function userLogin(opts: LoginOptions): Promise<LoginResult> {
	if (!LOGIN_NAME.test(opts.name)) throw new Error("name must be 1-40 letters, digits, '-' or '_', starting with a letter or digit");
	if (!/^https?:\/\//i.test(opts.url)) throw new Error("url must start with http:// or https://");
	if (opts.checkUrl !== undefined && !/^https?:\/\//i.test(opts.checkUrl)) throw new Error("check_url must start with http:// or https://");
	const core = opts.core ?? playwrightCore();
	if (!core) throw new Error("@playwright/cli is not installed in the opencode-security package");
	const placement = loginPlacement(opts.channel, !!opts.sandbox);
	if (placement.where === "refused") throw new Error(placement.reason);
	const inside = placement.where === "sandbox";
	const work = async (wrap?: BrowserWrap): Promise<LoginResult> => {
		// Outside the sandbox the proxy is given explicitly, under an id of its own; inside, the sandbox sets it.
		const daemonId = randomBytes(16).toString("base64url");
		const proxy = !inside && opts.sandbox ? opts.sandbox.proxyCredentials(daemonId) : undefined;
		if (!inside && opts.sandbox && !proxy) throw new Error("the sandbox proxy is not available for the login browser");
		const spki = opts.inspect ? opts.sandbox?.tlsCaSpki() : undefined;
		// Not under the sandbox's browser directory: sandboxed commands may reach sockets there (macOS).
		const runtime = mkdtempSync(join(realpathSync(existsSync("/tmp") ? "/tmp" : process.env.TMPDIR ?? "/tmp"), "ocsec-login-"));
		for (const d of ["s", "d", "r", "t", "c", "out"]) mkdirSync(join(runtime, d), { recursive: true, mode: 0o700 });
		mkdirSync(opts.dir, { recursive: true });
		const session = "login";
		const vars: Record<string, string> = {
			PWTEST_SOCKETS_DIR: join(runtime, "s"),
			PWTEST_DAEMON_SESSION_DIR: join(runtime, "d"),
			PWTEST_SERVER_REGISTRY: join(runtime, "r"),
			TMPDIR: join(runtime, "t"),
			// Chromium with a window keeps its crash database under ~/.config; inside the sandbox the home
			// directory is read-only, and Chromium dies at start when it cannot create it.
			...(inside ? { XDG_CONFIG_HOME: join(runtime, "c") } : {}),
			NO_UPDATE_NOTIFIER: "1",
			OCSEC_BROWSER: JSON.stringify({
				headed: true,
				...(opts.channel === "chrome" ? { channel: "chrome" } : {}),
				// Inside the OS sandbox Chromium's own sandbox cannot start; outside it stays on.
				...(inside ? { chromiumSandbox: false } : {}),
				...(proxy ? { proxy } : {}),
				...(spki ? { spki } : {}),
				idleTimeoutMs: opts.timeoutMs,
			}),
		};
		const node = opts.node ?? process.execPath;
		const out = join(runtime, "out");
		const fs = { denyRead: [], allowWrite: [runtime, opts.dir], denyWrite: [] };
		const exports = `export ${Object.entries(vars).map(([k, v]) => `${k}=${shq(v)}`).join(" ")}; cd ${shq(out)}; `;
		const shell = async (command: string, id: string) => (wrap ? wrap(exports + command, fs, id) : exports + command);
		const watch = opts.sandbox?.watch(daemonId);
		const observer = opts.observe ? opts.sandbox?.observe(daemonId) : undefined;
		if (opts.observe && opts.sandbox && !observer) throw new Error("the sandbox runtime cannot tell the login window's connections apart (run npm run patch-srt)");
		let daemon: ChildProcess | undefined;
		const client = async (args: string[], timeoutMs = 60_000) => {
			const command = await shell(`exec ${shq(node)} --no-warnings ${shq(core.client)} ${shq(`-s=${session}`)} ${args.map(shq).join(" ")}`, randomBytes(16).toString("base64url"));
			return new Promise<{ text: string; code: number | null }>((resolve) => {
				const child = spawn("/bin/bash", ["-c", command], { cwd: out, stdio: ["ignore", "pipe", "pipe"], detached: true });
				let text = "";
				child.stdout.on("data", (d) => (text += d));
				child.stderr.on("data", (d) => (text += d));
				const timer = setTimeout(() => {
					try {
						process.kill(-child.pid!, "SIGKILL");
					} catch {
						// already gone
					}
				}, timeoutMs);
				child.once("close", (code) => {
					clearTimeout(timer);
					resolve({ text, code });
				});
			});
		};
		try {
			const command = await shell(`exec ${shq(node)} --no-warnings ${shq(LAUNCHER)} ${shq(runtime)} ${shq(session)} ${shq(core.daemon)} ${shq(out)}`, daemonId);
			daemon = spawn("/bin/bash", ["-c", command], { cwd: out, detached: true, stdio: ["ignore", "pipe", "pipe"] });
			let log = "";
			await new Promise<void>((resolve, reject) => {
				const fail = (what: string) => {
					const lines = log.replace(/\u001b\[[0-9;]*m/g, "").split("\n").map((l) => l.trim()).filter(Boolean);
					const telling = [...new Set(lines.filter((l) => /\[err\]|Error:|X server|\$DISPLAY/.test(l) && !/<launching>|^at /.test(l)).map((l) => l.replace(/^['"\s-]+|['",\s]+$/g, "")))];
					const detail = (telling.length ? telling : lines).slice(0, 4).join(" | ").slice(0, 700);
					// The display hint only when the browser says so; other causes would be hidden behind it.
					const display = DISPLAY_FAILURE.test(log) ? " It needs a display the sandbox can reach." : "";
					reject(
						new Error(
							inside
								? `the login browser ${what} inside the sandbox${detail ? ` (${detail})` : ""}.${display} Alternatively install Google Chrome and set browserLoginChannel to "chrome".`
								: `the login browser ${what}${detail ? `: ${detail}` : ""}`,
						),
					);
				};
				const timer = setTimeout(() => fail("did not start within 45 s"), 45_000);
				const onData = (d: Buffer) => {
					log = (log + d.toString("utf8")).slice(-6000);
					if (log.includes("Daemon listening on")) {
						clearTimeout(timer);
						resolve();
					}
				};
				daemon!.stdout!.on("data", onData);
				daemon!.stderr!.on("data", onData);
				daemon!.once("exit", (code) => {
					clearTimeout(timer);
					fail(`exited while starting (code ${code})`);
				});
			});
			await client(["goto", opts.url]);
			// What a worker that loads the state will get: the window itself opens the page only a logged-in
			// user can open. A redirect by the page's own script comes after load, so the address is read a moment later.
			const runCheck = async (url: string): Promise<LoginCheck> => {
				const refusedBefore = watch?.lines().length ?? 0;
				await client(["goto", url]);
				await new Promise((r) => setTimeout(r, 1500));
				const final = evalText((await client(["--raw", "eval", "location.href"], 20_000)).text);
				const title = evalText((await client(["--raw", "eval", "document.title"], 20_000)).text).slice(0, 120);
				let shown = "";
				try {
					const u = new URL(final);
					shown = `${u.origin}${u.pathname}`;
				} catch {
					// the window was closed, or the page could not be read
				}
				// A page the rules refuse keeps its address and shows opencode-security's refusal: that is not the page asked for.
				const host = new URL(url).hostname;
				const refusedNow = (watch?.lines() ?? []).slice(refusedBefore).some((l) => l.includes(host));
				return { url, final_url: shown, title: refusedNow ? "refused by the rules of engagement" : title, passed: !refusedNow && loginCheckPassed(url, final) };
			};
			let check: LoginCheck | undefined;
			let cancelled: string | undefined;
			for (;;) {
				const answer = await opts.waitForUser();
				if (answer !== true) {
					const message = typeof answer === "object" ? answer.message.trim().slice(0, 500) : "";
					cancelled = message ? `the user reported a problem and the login was not completed: "${message}"` : "the user cancelled the login";
					break;
				}
				if (!opts.checkUrl) break;
				check = await runCheck(opts.checkUrl);
				if (check.passed) break;
				const next = opts.onCheckFailed ? await opts.onCheckFailed(check) : "save";
				if (next === "retry") continue;
				if (next === "cancel") cancelled = "the user cancelled the login after the logged-in check failed";
				break;
			}
			const refused = [...new Set(watch?.lines() ?? [])];
			const observed = observer?.hosts() ?? [];
			if (cancelled) return { saved: false, ...(check ? { check } : {}), cookies: [], origins: 0, refused, observed, placement: placement.where, note: cancelled };
			const file = join(opts.dir, `${opts.name}.json`);
			rmSync(file, { force: true });
			const saved = await client(["state-save", file], 20_000);
			if (!existsSync(file))
				return { saved: false, ...(check ? { check } : {}), cookies: [], origins: 0, refused, observed, placement: placement.where, note: `the login state could not be saved (the browser may have been closed): ${saved.text.trim().slice(0, 300)}` };
			chmodSync(file, 0o600);
			const state = JSON.parse(readFileSync(file, "utf8")) as { cookies?: Array<{ domain?: string }>; origins?: unknown[] };
			const byDomain = new Map<string, number>();
			for (const c of state.cookies ?? []) byDomain.set(String(c.domain ?? ""), (byDomain.get(String(c.domain ?? "")) ?? 0) + 1);
			return { saved: true, ...(check ? { check } : {}), file, cookies: [...byDomain].map(([domain, count]) => ({ domain, count })), origins: (state.origins ?? []).length, refused, observed, placement: placement.where };
		} finally {
			if (daemon) await client(["close"], 8_000).catch(() => undefined);
			if (daemon?.pid) {
				try {
					process.kill(-daemon.pid, "SIGKILL");
				} catch {
					// already gone
				}
			}
			watch?.stop();
			observer?.stop();
			rmSync(runtime, { recursive: true, force: true });
		}
	};
	// Hold the proxy mode while the user logs in: a restart would change the port the browser uses.
	// Marked as a long hold: a command that needs the other mode fails with a reason instead of waiting.
	return opts.sandbox ? opts.sandbox.withMode(opts.inspect, (wrap) => work(inside ? wrap : undefined), "the user's login window") : work();
}
