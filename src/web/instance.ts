// One web UI per working directory (docs/web-ui/ARCHITECTURE.md §2): its port, the record of the process
// that serves it (.opencode-security/web.json), and the check that keeps a second process in the
// same directory from starting another one. Web UIs of different directories run side by side. There is no access key: the address is all a browser needs.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { networkInterfaces } from "node:os";
import { dirname, join } from "node:path";

export const DATA_DIR = ".opencode-security";
export const PORT_BASE = 47100;
export const PORT_SPAN = 800;
export const PORT_TRIES = 20;

export interface WebRecord {
	pid: number;
	port: number;
	/** Random id of the serving server, answered by GET /api/ping. */
	instance: string;
	started_at: string;
}

/** Every address of this machine's interfaces, loopback included. */
export function machineAddresses(): string[] {
	return Object.values(networkInterfaces()).flatMap((list) => (list ?? []).map((a) => a.address));
}

/** IPv4 addresses other hosts can reach this machine at. */
export function networkAddresses(): string[] {
	return Object.values(networkInterfaces()).flatMap((list) => (list ?? []).filter((a) => !a.internal && a.family === "IPv4").map((a) => a.address));
}

/** The addresses of the web UI: on this machine, and from other hosts. */
export interface AccessLinks {
	local: string;
	network: string[];
}

export function accessLinks(port: number): AccessLinks {
	return { local: `http://127.0.0.1:${port}/`, network: networkAddresses().map((a) => `http://${a}:${port}/`) };
}

/** What to say under the addresses. */
export const LINK_NOTE = "No key is needed: anyone who can reach this port can read the review records and answer the questions the run asks you (scope, rules, logins), so use it on trusted networks only.";

/** The links as shown to the user. */
export function linksText(links: AccessLinks): string {
	return [links.local, ...links.network.map((l) => `from another host: ${l}`)].join("\n");
}

export function webRecordPath(cwd: string): string {
	return join(cwd, DATA_DIR, "web.json");
}

/** Where a process keeps the servers it runs (host.ts), on globalThis so that a reloaded plugin finds them. */
export const WEB_SLOT = Symbol.for("opencode-security.web.v2");

/** One name per directory, however it is spelled: what its port and its server go by. */
export function directoryKey(cwd: string): string {
	try {
		return realpathSync(cwd);
	} catch {
		// a directory that cannot be resolved keeps its spelling
		return cwd;
	}
}

/** The port this directory asks for first: the same one every time a server starts here. */
export function preferredPort(cwd: string): number {
	return PORT_BASE + (createHash("sha256").update(directoryKey(cwd)).digest().readUInt32BE(0) % PORT_SPAN);
}

/** Ports to try in order: the configured one, else the preferred one and the next PORT_TRIES - 1. */
export function candidatePorts(cwd: string, configured?: number): number[] {
	if (configured) return [configured];
	const first = preferredPort(cwd);
	return Array.from({ length: PORT_TRIES }, (_, i) => first + i);
}

export function readWebRecord(cwd: string): WebRecord | undefined {
	try {
		const r = JSON.parse(readFileSync(webRecordPath(cwd), "utf8")) as WebRecord;
		return Number.isInteger(r.pid) && Number.isInteger(r.port) && typeof r.instance === "string" ? r : undefined;
	} catch {
		return undefined;
	}
}

export function writeWebRecord(cwd: string, record: WebRecord): void {
	const path = webRecordPath(cwd);
	const dir = dirname(path);
	if (!existsSync(dir)) {
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, ".gitignore"), "# opencode-security review records and artifacts\n*\n");
	}
	const tmp = `${path}.${process.pid}.tmp`;
	writeFileSync(tmp, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600 });
	renameSync(tmp, path);
}

/** Remove the record when it is this server's (another session may have replaced it). */
export function removeWebRecord(cwd: string, instance: string): void {
	if (readWebRecord(cwd)?.instance === instance) rmSync(webRecordPath(cwd), { force: true });
}

function alive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === "EPERM";
	}
}

/** GET /api/ping of a local port; the instance id it answers, or undefined. */
export function ping(port: number, timeoutMs = 1500): Promise<string | undefined> {
	return new Promise((resolve) => {
		const req = request({ host: "127.0.0.1", port, path: "/api/ping", headers: { host: `127.0.0.1:${port}` }, timeout: timeoutMs }, (res) => {
			let body = "";
			res.setEncoding("utf8");
			res.on("data", (d) => (body += d));
			res.on("end", () => {
				try {
					resolve(res.statusCode === 200 ? (JSON.parse(body) as { instance?: string }).instance : undefined);
				} catch {
					resolve(undefined);
				}
			});
		});
		req.on("timeout", () => req.destroy());
		req.on("error", () => resolve(undefined));
		req.end();
	});
}

/**
 * The web UI another process serves for this directory, if any. A record whose process is gone, or
 * whose port answers with another instance, is stale and removed.
 */
export async function servedElsewhere(cwd: string): Promise<WebRecord | undefined> {
	const r = readWebRecord(cwd);
	if (!r || r.pid === process.pid) return undefined;
	if (alive(r.pid) && (await ping(r.port)) === r.instance) return r;
	rmSync(webRecordPath(cwd), { force: true });
	return undefined;
}

/**
 * The web UI port of this directory, for the sandbox to refuse (ARCHITECTURE.md §5.6). Read from
 * the record, re-read when it changes; workers have no server of their own and read it the same way.
 */
export function webUiPort(cwd: string): number | undefined {
	const path = webRecordPath(cwd);
	let mtime: number;
	try {
		mtime = statSync(path).mtimeMs;
	} catch {
		portCache.delete(cwd);
		return undefined;
	}
	const hit = portCache.get(cwd);
	if (hit && hit.mtime === mtime) return hit.port;
	const port = readWebRecord(cwd)?.port;
	portCache.set(cwd, { mtime, port });
	return port;
}

const portCache = new Map<string, { mtime: number; port: number | undefined }>();

/** The addresses of the server another process runs for this directory. */
export async function linksFromElsewhere(cwd: string): Promise<{ pid: number; port: number; links: AccessLinks } | undefined> {
	const r = await servedElsewhere(cwd);
	return r ? { pid: r.pid, port: r.port, links: accessLinks(r.port) } : undefined;
}
