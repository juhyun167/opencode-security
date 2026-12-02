// The launcher and the sandbox host with the real sandbox: a bound session's commands run under the
// policy, an unbound session gets the plain shell, and a bound session without its host runs nothing.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { browserAvailability } from "../src/browser/install.ts";
import { browserRequest } from "../src/sidecar/client.ts";
import { listBlocks } from "../src/core/policy-store.ts";
import { startHost } from "../src/sidecar/host.ts";
import { bindingFile, removeBinding, socketPath, writeBinding, writeLauncher } from "../src/sidecar/launcher.ts";
import { activeRun, approvePolicy, tempDb } from "./helpers.ts";

const has = (c: string) => spawnSync("sh", ["-c", `command -v ${c}`]).status === 0;
const supported = process.platform === "linux" && has("bwrap") && has("socat") && has("curl");

test("commands of a bound session run in its sandbox under the policy; other sessions are not touched", { skip: supported ? false : "needs bubblewrap, socat and curl", timeout: 60_000 }, async () => {
	const t = tempDb();
	const server = createServer((_req, res) => res.end("target says hello"));
	await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
	const port = (server.address() as { port: number }).port;
	const other = createServer((_req, res) => res.end("out of scope"));
	await new Promise<void>((r) => other.listen(0, "127.0.0.1", () => r()));
	const otherPort = (other.address() as { port: number }).port;
	let host: Awaited<ReturnType<typeof startHost>> | undefined;
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: String(port) }]);
		const launcher = writeLauncher(t.dir, process.execPath);
		// The host runs in this process, so the launcher must not block it: commands are awaited, never run synchronously.
		const sh = (session: string | undefined, command: string, killAfterMs?: number) =>
			new Promise<{ status: number | null; stdout: string }>((resolve) => {
				const child = spawn(launcher, ["-c", command], { cwd: t.dir, env: { ...process.env, OCSEC_REAL_SHELL: "/bin/bash", ...(session ? { OPENCODE_SESSION_ID: session } : {}) } });
				let stdout = "";
				child.stdout.on("data", (d) => (stdout += d));
				child.stderr.on("data", (d) => (stdout += d));
				if (killAfterMs) setTimeout(() => child.kill("SIGTERM"), killAfterMs);
				child.on("close", (status) => resolve({ status, stdout }));
			});

		// no binding: the real shell, no sandbox
		const plain = await sh("ses_other", `curl -s --noproxy '*' http://127.0.0.1:${otherPort}/`);
		assert.equal(plain.stdout, "out of scope");

		// bound, but its host is not running: nothing runs
		const socket = socketPath(t.dir, "ses_worker");
		writeBinding(t.dir, "ses_worker", socket);
		const dead = await sh("ses_worker", "echo should-not-run");
		assert.equal(dead.status, 126);
		assert.match(dead.stdout, /sandbox host of this session is not reachable/);
		assert.doesNotMatch(dead.stdout, /should-not-run\n/);

		host = await startHost({ sessionId: "ses_worker", runId: run.id, actor: "worker", intentId, db: t.path, cwd: t.dir, socket });
		assert.equal(host.failure, undefined);
		const ok = await sh("ses_worker", `echo "sid=$OPENCODE_SESSION_ID"; curl -s http://127.0.0.1:${port}/; exit 7`);
		assert.equal(ok.status, 7, "the command's exit code comes back");
		assert.match(ok.stdout, /sid=ses_worker/);
		assert.match(ok.stdout, /target says hello/);

		const refused = await sh("ses_worker", `curl -s -m 5 http://127.0.0.1:${otherPort}/`);
		assert.doesNotMatch(refused.stdout, /out of scope/);
		assert.match(refused.stdout, /\[opencode-security policy\]/);
		const blocks = listBlocks(t.db, run.id, { intentId });
		assert.ok(blocks.some((b) => b.target === `127.0.0.1:${otherPort}`), "the refusal is recorded for the worker's intent");

		// the record cannot be written from the sandbox, and neither can the binding files
		const write = await sh("ses_worker", `echo x >> ${JSON.stringify(t.path)} 2>&1; echo "rc=$?"; rm -f ${JSON.stringify(bindingFile(t.dir, "ses_worker"))} 2>&1; echo "rm=$?"`);
		assert.match(write.stdout, /rc=[1-9]/);
		assert.match(write.stdout, /rm=[1-9]/);

		// a stopped command does not keep running
		const started = Date.now();
		await sh("ses_worker", "sleep 31", 1500);
		assert.ok(Date.now() - started < 10_000);
		await new Promise((r) => setTimeout(r, 500));
		assert.equal(spawnSync("pgrep", ["-x", "-f", "sleep 31"]).stdout.toString().trim(), "", "the sandboxed command was stopped with its launcher");

		removeBinding(t.dir, "ses_worker");
		assert.equal((await sh("ses_worker", "echo free")).stdout, "free\n");
	} finally {
		await host?.close();
		server.close();
		other.close();
		t.cleanup();
	}
});

test("a worker's browser runs in its sandbox host: allowed pages load, others are refused, and without browser.use it does not start", { skip: supported && browserAvailability().ok ? false : "needs the sandbox and the headless browser (node scripts/setup-browser.mjs)", timeout: 120_000 }, async () => {
	const t = tempDb();
	const page = createServer((_req, res) => {
		res.setHeader("content-type", "text/html");
		res.end("<title>notes app</title><p id=who>hello from the target</p>");
	});
	await new Promise<void>((r) => page.listen(0, "127.0.0.1", () => r()));
	const port = (page.address() as { port: number }).port;
	const other = createServer((_req, res) => res.end("<title>out of scope</title>"));
	await new Promise<void>((r) => other.listen(0, "127.0.0.1", () => r()));
	const otherPort = (other.address() as { port: number }).port;
	let host: Awaited<ReturnType<typeof startHost>> | undefined;
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: String(port) }]);
		const socket = socketPath(t.dir, "ses_browser");
		host = await startHost({ sessionId: "ses_browser", runId: run.id, actor: "worker", intentId, db: t.path, cwd: t.dir, artifactDir: join(t.dir, "artifacts"), socket, browser: { commandTimeoutSeconds: 60, idleTimeoutSeconds: 600 } });
		await assert.rejects(browserRequest(socket, ["goto", `http://127.0.0.1:${port}/`]), /browser is not allowed by policy/);

		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: String(port) },
			{ effect: "allow", action: "browser.use" },
		]);
		const loaded = await browserRequest(socket, ["goto", `http://127.0.0.1:${port}/`]);
		assert.match(loaded, /notes app/);
		assert.match(await browserRequest(socket, ["--raw", "eval", "document.querySelector('#who').textContent"]), /hello from the target/);
		const refused = await browserRequest(socket, ["goto", `http://127.0.0.1:${otherPort}/`]).catch((e: Error) => e.message);
		assert.doesNotMatch(refused, /out of scope/);
		assert.ok(listBlocks(t.db, run.id, { intentId }).some((b) => b.target.includes(String(otherPort))), "the browser's refused connection is recorded for the intent");
		await assert.rejects(browserRequest(socket, ["attach", "x"]), /not allowed/);
	} finally {
		await host?.close();
		page.close();
		other.close();
		t.cleanup();
	}
});
