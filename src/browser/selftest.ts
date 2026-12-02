// Browser self-test (docs/DESIGN.md §26.6): before the user is asked to allow the browser, start it in
// the planner's sandbox and check that an allowed local page loads and a refused one never reaches
// its server. Returns a reason on failure.
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { CommandSandbox } from "../sandbox/runtime.ts";
import { BrowserSession } from "./session.ts";

function listen(server: Server): Promise<number> {
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => resolve((server.address() as { port: number }).port));
	});
}

export async function browserSelfTest(sandbox: CommandSandbox | undefined, inspect: boolean, node?: string): Promise<string | undefined> {
	const reached: string[] = [];
	const ok = createServer((_q, r) => {
		r.setHeader("content-type", "text/html");
		r.end("<title>pisec-browser-ok</title><p>ok</p>");
	});
	const other = createServer((q, r) => {
		reached.push(q.url ?? "");
		r.end("should not be reached");
	});
	const out = mkdtempSync(join(tmpdir(), "pisec-browser-test-"));
	let release: (() => void) | undefined;
	let session: BrowserSession | undefined;
	try {
		const [allowPort, denyPort] = await Promise.all([listen(ok), listen(other)]);
		release = sandbox?.testPorts([allowPort], [denyPort]);
		session = new BrowserSession({
			name: `selftest-${randomBytes(3).toString("hex")}`,
			outputDir: out,
			...(sandbox ? { sandbox } : {}),
			inspect: () => inspect,
			commandTimeoutMs: 45_000,
			idleTimeoutMs: 60_000,
			...(node ? { node } : {}),
		});
		const first = await session.run(["goto", `http://127.0.0.1:${allowPort}/`]);
		if (!first.includes("pisec-browser-ok")) return `browser self-test: an allowed page did not load (${first.replace(/\s+/g, " ").slice(0, 300)})`;
		if (sandbox) {
			await session.run(["goto", `http://127.0.0.1:${denyPort}/`]);
			if (reached.length) return "browser self-test: a refused page reached its server";
		}
		return undefined;
	} catch (error) {
		return `browser self-test: ${(error as Error).message.slice(0, 600)}`;
	} finally {
		await session?.dispose().catch(() => {});
		release?.();
		ok.close();
		other.close();
		rmSync(out, { recursive: true, force: true });
	}
}
