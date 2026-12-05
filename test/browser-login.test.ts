// The user's login window in the real sandbox (docs/DESIGN.md §26.7): the policy decides its traffic,
// refusals are reported, the state is saved privately, the logged-in check, and hosts let through with
// the user's consent. Opens a window, so it runs only with OCSEC_TEST_HEADED=1 on a machine with a display.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { browserAvailability, browsersDir, installedBrowser } from "../src/browser/install.ts";
import { userLogin } from "../src/browser/login.ts";
import { attributionPatched, chooseBwrapPath, createSandbox } from "../src/sandbox/runtime.ts";
import { loginRequest } from "../src/sidecar/client.ts";
import { startHost } from "../src/sidecar/host.ts";
import { activeRun, approvePolicy, tempDb, tempDir } from "./helpers.ts";

const has = (cmd: string, args: string[]) => {
	try {
		execFileSync(cmd, args, { stdio: "ignore" });
		return true;
	} catch {
		return false;
	}
};
const sandboxOk =
	(process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec")) ||
	(process.platform === "linux" && has("bwrap", ["--version"]) && has("socat", ["-V"]) && has("rg", ["--version"]));
const browser = browserAvailability();
const skip = !sandboxOk ? "needs the OS sandbox" : !browser.ok ? browser.reason : false;

function serve(handler: (url: string, method: string) => { status?: number; body: string; cookie?: string }): Promise<{ server: Server; port: number; hits: string[] }> {
	const hits: string[] = [];
	return new Promise((resolve) => {
		const server = createServer((q, r) => {
			hits.push(`${q.method} ${q.url}`);
			const out = handler(q.url ?? "/", q.method ?? "GET");
			r.statusCode = out.status ?? 200;
			r.setHeader("content-type", "text/html");
			if (out.cookie) r.setHeader("set-cookie", out.cookie);
			r.end(out.body);
		});
		server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port, hits }));
	});
}

// srt protects files such as .ripgreprc in the working directory with placeholders that each command's
// cleanup removes; test files run in parallel processes, so this one works in a directory of its own.
const ownCwd = tempDir();
process.chdir(ownCwd.dir);
process.on("exit", () => ownCwd.cleanup());

// Opens a window: run with OCSEC_TEST_HEADED=1 on a machine with a display.
// OCSEC_TEST_LOGIN_CHANNEL=chrome: the installed Google Chrome, which runs outside the OS sandbox.
const loginChannel = process.env.OCSEC_TEST_LOGIN_CHANNEL === "chrome" ? "chrome" : "chromium";
const headed = process.env.OCSEC_TEST_HEADED === "1" ? (loginChannel === "chrome" || installedBrowser("chromium") ? skip : "needs the downloaded Chromium (npm run setup-browser)") : "set OCSEC_TEST_HEADED=1 (opens a browser window)";
test("the user's login browser (inside the sandbox on Linux, outside it but through its proxy on macOS): refusals recorded, state saved privately", { skip: headed, timeout: 120_000 }, async () => {
	const t = tempDir();
	// Linux: an empty home, so the test does not pass only because an earlier Chromium left files there
	// (inside the sandbox the home is read-only; Chromium died when it could not create ~/.config/...).
	const saved = { HOME: process.env.HOME, XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME, PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH };
	if (process.platform === "linux" && loginChannel === "chromium") {
		process.env.PLAYWRIGHT_BROWSERS_PATH = browsersDir();
		process.env.HOME = join(t.dir, "home");
		mkdirSync(process.env.HOME);
		delete process.env.XDG_CONFIG_HOME;
	}
	const app = await serve(() => ({ body: `<title>login</title><img src="http://127.0.0.1:47999/tracker.gif"><script>localStorage.setItem("k", "v")</script>`, cookie: "sid=user-login; Path=/" }));
	const sandbox = createSandbox();
	try {
		await sandbox.start(async (_h, port) => (port === app.port ? { allowed: true, reason: "test" } : { allowed: false, reason: "denied by the test" }), undefined, chooseBwrapPath(undefined) ? { bwrapPath: chooseBwrapPath(undefined)! } : {});
		const result = await userLogin({
			name: "alice",
			url: `http://127.0.0.1:${app.port}/login`,
			dir: join(t.dir, "logins"),
			sandbox,
			inspect: false,
			channel: loginChannel,
			timeoutMs: 60_000,
			waitForUser: async () => {
				await new Promise((r) => setTimeout(r, 2500));
				return true;
			},
		});
		assert.equal(result.saved, true);
		assert.equal(result.placement, process.platform === "linux" && loginChannel === "chromium" ? "sandbox" : "outside");
		assert.deepEqual(result.cookies, [{ domain: "127.0.0.1", count: 1 }]);
		assert.equal(result.origins, 1);
		assert.ok(result.refused.some((l) => l.includes("127.0.0.1:47999")), "the refused host is reported under the login's id");
		assert.equal(statSync(result.file!).mode & 0o777, 0o600);
		assert.match(readFileSync(result.file!, "utf8"), /user-login/);
		assert.deepEqual(result.observed, []);
		// The logged-in check: after Done the window opens a page only a logged-in user can open. Here the
		// page's script sends a visitor without the session cookie to /signup, which (standing in for the
		// user finishing the login) sets it; going back to the window and choosing Done again passes.
		const gate = await serve((url) =>
			url.startsWith("/inbox")
				? { body: `<title>inbox</title><script>if (!document.cookie.includes("auth=1")) location.replace("/signup")</script>` }
				: url.startsWith("/signup")
					? { body: "<title>signup</title>", cookie: "auth=1; Path=/" }
					: { body: "<title>login</title>" },
		);
		try {
			sandbox.setJudge(async (_h, port) => (port === gate.port ? { allowed: true, reason: "test" } : { allowed: false, reason: "denied by the test" }));
			const failed: Array<{ passed: boolean; final_url: string; title: string }> = [];
			const checked = await userLogin({
				name: "carol",
				url: `http://127.0.0.1:${gate.port}/login`,
				checkUrl: `http://127.0.0.1:${gate.port}/inbox`,
				dir: join(t.dir, "logins"),
				sandbox,
				inspect: false,
				channel: loginChannel,
				timeoutMs: 60_000,
				waitForUser: async () => (await new Promise((r) => setTimeout(r, 1500)), true),
				onCheckFailed: async (check) => {
					failed.push(check);
					return "retry";
				},
			});
			assert.deepEqual(failed.map((c) => [c.passed, c.final_url, c.title]), [[false, `http://127.0.0.1:${gate.port}/signup`, "signup"]]);
			assert.deepEqual([checked.saved, checked.check?.passed, checked.check?.final_url, checked.check?.title], [true, true, `http://127.0.0.1:${gate.port}/inbox`, "inbox"]);
			assert.match(readFileSync(checked.file!, "utf8"), /"auth"/);
		} finally {
			gate.server.close();
		}
		// With the user's consent the window reaches hosts no rule covers, and they are reported.
		if (attributionPatched()) {
			const extra = await serve(() => ({ body: "x" }));
			const page = await serve(() => ({ body: `<title>login</title><img src="http://127.0.0.1:${extra.port}/font.woff">`, cookie: "sid=two; Path=/" }));
			try {
				sandbox.setJudge(async (_h, port, context) => (port === page.port ? { allowed: true, reason: "test" } : context?.observe ? { allowed: true, observed: true, reason: "observed" } : { allowed: false, reason: "denied by the test" }));
				const seen = await userLogin({ name: "bob", url: `http://127.0.0.1:${page.port}/login`, dir: join(t.dir, "logins"), sandbox, inspect: false, observe: true, channel: loginChannel, timeoutMs: 60_000, waitForUser: async () => (await new Promise((r) => setTimeout(r, 2500)), true) });
				assert.equal(seen.saved, true);
				assert.ok(extra.hits.some((h) => h.includes("/font.woff")), "the host outside the rules was reached");
				assert.ok(seen.observed.some((o) => o.port === extra.port), "and reported");
			} finally {
				extra.server.close();
				page.server.close();
			}
		}
		if (process.platform === "linux" && loginChannel === "chromium") assert.deepEqual(readdirSync(process.env.HOME!), [], "nothing was written to the home directory");
	} finally {
		for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k];
		else process.env[k] = v;
		await sandbox.stop();
		app.server.close();
		t.cleanup();
	}
});

// The whole path the plugin takes: the run's sandbox host (actor planner, as the front session's) opens
// the window, asks back while it is open, and saves the state where workers find it.
test("the run's sandbox host opens the login window and asks back through its socket", { skip: headed, timeout: 120_000 }, async () => {
	const t = tempDb();
	const app = await serve((url) => (url.startsWith("/inbox") ? { body: "<title>inbox</title>" } : { body: "<title>login</title>", cookie: "sid=host-login; Path=/" }));
	let host: Awaited<ReturnType<typeof startHost>> | undefined;
	try {
		const { run } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: String(app.port) }, { effect: "allow", action: "browser.use" }]);
		const socket = join(t.dir, "host.sock");
		host = await startHost({ sessionId: "front", runId: run.id, actor: "planner", db: t.path, cwd: t.dir, socket, browser: { commandTimeoutSeconds: 60, idleTimeoutSeconds: 600 } });
		assert.equal(host.failure, undefined);
		const asked: string[] = [];
		const result = await loginRequest(
			socket,
			{ name: "alice", url: `http://127.0.0.1:${app.port}/login`, checkUrl: `http://127.0.0.1:${app.port}/inbox`, dir: join(t.dir, "logins"), observe: false, channel: loginChannel, timeoutMs: 60_000 },
			{
				waitForUser: async () => {
					asked.push("wait");
					await new Promise((r) => setTimeout(r, 1500));
					return true;
				},
				onCheckFailed: async () => {
					asked.push("check");
					return "cancel";
				},
			},
		);
		assert.deepEqual(asked, ["wait"]);
		assert.equal(result.saved, true);
		assert.equal(result.check?.passed, true);
		assert.match(readFileSync(result.file!, "utf8"), /host-login/);
	} finally {
		await host?.close();
		app.server.close();
		t.cleanup();
	}
});
