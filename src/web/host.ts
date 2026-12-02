// The web UI's place in the opencode process (docs/web-ui/ARCHITECTURE.md §3). One server per process,
// kept when the plugin is set up again (a reload replaces the plugin instance, not the process), and
// stopped when opencode quits.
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

/** Start the server of this directory unless this process or another one already serves it. */
export async function startWeb(opts: { cwd: string; dbPath: string; port?: number; assetsDir?: string }): Promise<WebStart> {
	const own = currentWebServer();
	if (own && own.cwd === opts.cwd) {
		// Its record may have been removed with .opencode-security/: without it other processes start a second server.
		own.ensureRecord();
		return { kind: "running", server: own };
	}
	if (own) await own.stop("this opencode process now serves the web UI of another directory");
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

// opencode quits through process exit; tell open pages before the process is gone.
process.once("exit", () => {
	const s = slot().server;
	if (s?.running) void s.stop("opencode has quit");
});
