// The web UI's place in the opencode process (docs/web-ui/ARCHITECTURE.md §3). One server per working
// directory: an opencode process that works in several directories serves each of them on its own port.
// The servers are kept when the plugin is set up again (a reload replaces the plugin instance, not the
// process), and stopped when opencode quits.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { PACKAGE_ROOT } from "../mcp/launch.ts";
import { directoryKey, servedElsewhere, WEB_SLOT } from "./instance.ts";
import { WebServer } from "./server.ts";

/** The servers of this process and the starts under way, by directoryKey(cwd). */
type Slot = { servers: Map<string, WebServer>; starting: Map<string, Promise<WebStart>> };
const slot = (): Slot => ((globalThis as Record<symbol, Slot>)[WEB_SLOT] ??= { servers: new Map(), starting: new Map() });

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

/** The server this process runs for this directory, if any. */
export function currentWebServer(cwd: string): WebServer | undefined {
	const key = directoryKey(cwd);
	const s = slot().servers.get(key);
	if (s && !s.running) slot().servers.delete(key);
	return s?.running ? s : undefined;
}

export interface WebStartOptions {
	cwd: string;
	dbPath: string;
	port?: number;
	assetsDir?: string;
}

/**
 * Start the server of this directory unless this process or another one already serves it. Servers
 * of other directories are left alone. Calls for one directory that overlap share one start.
 */
export function startWeb(opts: WebStartOptions): Promise<WebStart> {
	const key = directoryKey(opts.cwd);
	const own = currentWebServer(opts.cwd);
	if (own) {
		// Its record may have been removed with .opencode-security/: without it other processes start a second server.
		own.ensureRecord();
		return Promise.resolve({ kind: "running", server: own });
	}
	const { starting } = slot();
	const pending = starting.get(key);
	if (pending) return pending;
	const started = start(key, opts).finally(() => starting.delete(key));
	starting.set(key, started);
	return started;
}

async function start(key: string, opts: WebStartOptions): Promise<WebStart> {
	const other = await servedElsewhere(opts.cwd);
	if (other) return { kind: "elsewhere", pid: other.pid, port: other.port };
	const assetsDir = opts.assetsDir ?? WEB_ASSETS;
	if (!existsSync(join(assetsDir, "manifest.json"))) return { kind: "failed", reason: `the page is not built (${assetsDir} is missing); run npm run build in the opencode-security package` };
	try {
		const server = new WebServer({ cwd: opts.cwd, dbPath: opts.dbPath, assetsDir, version: packageVersion(), ...(opts.port ? { port: opts.port } : {}) });
		await server.start();
		slot().servers.set(key, server);
		return { kind: "started", server };
	} catch (error) {
		return { kind: "failed", reason: (error as Error).message };
	}
}

/** Stop the server this process runs for this directory; false when it runs none. */
export async function stopWeb(cwd: string, reason?: string): Promise<boolean> {
	const key = directoryKey(cwd);
	// A start under way is stopped once it has come up.
	await slot().starting.get(key);
	const s = slot().servers.get(key);
	slot().servers.delete(key);
	if (!s?.running) return false;
	await s.stop(reason);
	return true;
}

// opencode quits through process exit; tell open pages before the process is gone.
process.once("exit", () => {
	for (const s of slot().servers.values()) if (s.running) void s.stop("opencode has quit");
});
