// The web UI's place in a pi session (docs/web-ui/ARCHITECTURE.md §3). One server per pi process,
// kept across /reload, /new, /resume, and /fork (the extension instance is replaced, the process is
// not), and stopped when pi quits.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { PACKAGE_ROOT } from "../mcp/launch.ts";
import { servedElsewhere } from "./instance.ts";
import { WebServer } from "./server.ts";

const SLOT = Symbol.for("opencode-security.web");
type Slot = { server?: WebServer };
const slot = (): Slot => ((globalThis as Record<symbol, Slot>)[SLOT] ??= {});

export const WEB_ASSETS = join(PACKAGE_ROOT, "dist", "web");

function packageVersion(): string {
	try {
		return String((JSON.parse(readFileSync(join(PACKAGE_ROOT, "package.json"), "utf8")) as { version?: string }).version ?? "");
	} catch {
		return "";
	}
}

export type WebStart =
	| { kind: "started" | "running"; server: WebServer }
	| { kind: "elsewhere"; pid: number; port: number }
	| { kind: "failed"; reason: string };

/** This process's server, if it runs for this directory. */
export function currentWebServer(cwd?: string): WebServer | undefined {
	const s = slot().server;
	return s?.running && (cwd === undefined || s.cwd === cwd) ? s : undefined;
}

/** Start the server of this directory unless this process or another pi session already serves it. */
export async function startWeb(opts: { cwd: string; dbPath: string; port?: number; assetsDir?: string }): Promise<WebStart> {
	const own = currentWebServer();
	if (own && own.cwd === opts.cwd) return { kind: "running", server: own };
	if (own) await own.stop("pi moved to another directory");
	const other = await servedElsewhere(opts.cwd);
	if (other) return { kind: "elsewhere", pid: other.pid, port: other.port };
	const assetsDir = opts.assetsDir ?? WEB_ASSETS;
	if (!existsSync(join(assetsDir, "manifest.json"))) return { kind: "failed", reason: `the page is not built (${assetsDir} is missing); run npm run build in the opencode-security package` };
	try {
		const server = new WebServer({ cwd: opts.cwd, dbPath: opts.dbPath, assetsDir, version: packageVersion(), ...(opts.port ? { port: opts.port } : {}) });
		await server.start();
		slot().server = server;
		return { kind: "started", server };
	} catch (error) {
		return { kind: "failed", reason: (error as Error).message };
	}
}

export async function stopWeb(reason?: string): Promise<boolean> {
	const s = slot().server;
	slot().server = undefined;
	if (!s?.running) return false;
	await s.stop(reason);
	return true;
}

/**
 * session_shutdown: pi quitting ends the server; a replaced session keeps it for the next extension
 * instance, which stops it in session_start when the directory changed (keepFor).
 */
export async function onSessionShutdown(reason: string | undefined): Promise<void> {
	if (reason === undefined || reason === "quit") await stopWeb("pi has quit");
}

export async function keepFor(cwd: string): Promise<void> {
	const s = slot().server;
	if (s && s.cwd !== cwd) await stopWeb("pi moved to another directory");
}

// pi quits through process exit in some paths (signals); tell open pages before the process is gone.
process.once("exit", () => {
	const s = slot().server;
	if (s?.running) void s.stop("pi has quit");
});
