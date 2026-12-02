// The web UI server of one working directory (docs/web-ui/ARCHITECTURE.md). It runs inside the opencode
// process (or ocsec's, for "ocsec web"), listens on 0.0.0.0, reads the review database through its own read-only
// connection, and serves the page from files built into dist/web. Every API call needs the
// directory's access key, which the link from /security-review web (or ocsec web) carries.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { Socket } from "node:net";
import { join, normalize } from "node:path";
import { type Db, DbHandle } from "../core/db.ts";
import * as api from "./api.ts";
import { ApiError } from "./api.ts";
import { accessKey, type AccessLinks, accessLinks, candidatePorts, machineAddresses, readAccessKey, readWebRecord, removeWebRecord, type WebRecord, webKeyPath, writeWebRecord } from "./instance.ts";

export const MAX_STREAMS = 8;
const AUTH_FAILURE_LIMIT = 10;
const AUTH_WINDOW_MS = 60_000;
const HEARTBEAT_MS = 15_000;

export const SECURITY_HEADERS: Record<string, string> = {
	"Content-Security-Policy":
		"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
	"Cross-Origin-Opener-Policy": "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
};

export interface WebServerOptions {
	cwd: string;
	dbPath: string;
	/** dist/web: the built page and its manifest.json. */
	assetsDir: string;
	version: string;
	/** web.port of the configuration; otherwise the directory's own port (ARCHITECTURE.md §2.2). */
	port?: number;
	/** How often the database is checked for changes. */
	pollMs?: number;
}

interface Asset {
	body: Buffer;
	type: string;
	immutable: boolean;
}

/** The files the server may send, read once at start: request paths are only looked up here. */
export function loadAssets(dir: string): Map<string, Asset> {
	const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8")) as { files: Record<string, { file: string; type: string; immutable?: boolean }> };
	const out = new Map<string, Asset>();
	for (const [route, f] of Object.entries(manifest.files)) {
		const file = normalize(f.file);
		if (file.startsWith("..") || file.startsWith("/")) throw new Error(`manifest entry ${route} leaves ${dir}`);
		out.set(route, { body: readFileSync(join(dir, file)), type: f.type, immutable: !!f.immutable });
	}
	if (!out.has("/index.html")) throw new Error("manifest.json has no /index.html");
	return out;
}

function sameSecret(given: string, expected: string): boolean {
	const a = Buffer.from(given);
	const b = Buffer.from(expected);
	return a.length === b.length && timingSafeEqual(a, b);
}

/** The database's change counter as this connection sees it: other connections' commits move it. */
function dataVersion(db: Db): number {
	return (db.prepare("PRAGMA data_version").get() as { data_version: number }).data_version;
}

export class WebServer {
	readonly instance = randomBytes(12).toString("hex");
	readonly cwd: string;
	private readonly opts: WebServerOptions;
	private readonly assets: Map<string, Asset>;
	/** The directory's access key, read again when its file changes (another process may reset it). */
	private token = "";
	private tokenStamp = -1;
	private failures: number[] = [];
	private blockedUntil = 0;
	private server: Server | undefined;
	private sockets = new Set<Socket>();
	private streams = new Set<ServerResponse>();
	/** The read-only connection; it follows the file, so removed records are not read on (ARCHITECTURE.md §3.3). */
	private readonly records: DbHandle;
	private version = 0;
	/** What the last poll saw: no database, or a connection and its change counter. */
	private seen: string | undefined;
	private record: WebRecord | undefined;
	private poller: ReturnType<typeof setInterval> | undefined;
	private heartbeat: ReturnType<typeof setInterval> | undefined;
	port = 0;

	constructor(opts: WebServerOptions) {
		this.opts = opts;
		this.cwd = opts.cwd;
		this.assets = loadAssets(opts.assetsDir);
		this.records = new DbHandle(opts.dbPath, { readOnly: true });
	}

	get running(): boolean {
		return !!this.server;
	}

	/** Listen on the first free port of this directory and record it in .opencode-security/web.json. */
	async start(): Promise<number> {
		if (this.server) return this.port;
		const server = createServer((req, res) => void this.handle(req, res));
		server.on("connection", (s) => {
			this.sockets.add(s);
			s.on("close", () => this.sockets.delete(s));
		});
		const ports = [...candidatePorts(this.cwd, this.opts.port), ...(this.opts.port ? [] : [0])];
		let lastError: unknown;
		for (const port of ports) {
			try {
				await new Promise<void>((resolve, reject) => {
					const onError = (e: unknown) => reject(e);
					server.once("error", onError);
					server.listen(port, "0.0.0.0", () => {
						server.off("error", onError);
						resolve();
					});
				});
				lastError = undefined;
				break;
			} catch (error) {
				lastError = error;
				if ((error as NodeJS.ErrnoException).code !== "EADDRINUSE") break;
			}
		}
		if (lastError) throw lastError;
		// Never keep the process alive: the server ends with it (ARCHITECTURE.md §3.2).
		server.unref();
		this.server = server;
		this.port = (server.address() as { port: number }).port;
		this.record = { pid: process.pid, port: this.port, instance: this.instance, started_at: new Date().toISOString() };
		writeWebRecord(this.cwd, this.record);
		this.key();
		this.poll();
		this.poller = setInterval(() => this.poll(), this.opts.pollMs ?? 500);
		this.poller.unref();
		this.heartbeat = setInterval(() => this.broadcast(": keep-alive\n\n"), HEARTBEAT_MS);
		this.heartbeat.unref();
		return this.port;
	}

	/** The key in force. A changed key file takes effect at once: pages with the old key are told and lose access. */
	private key(): string {
		let stamp = 0;
		try {
			stamp = statSync(webKeyPath(this.cwd)).mtimeMs;
		} catch {
			// no file: one is written below
		}
		if (stamp === this.tokenStamp && this.token) return this.token;
		const next = readAccessKey(this.cwd) ?? accessKey(this.cwd);
		if (this.token && next !== this.token) {
			this.broadcast(`event: bye\ndata: ${JSON.stringify({ reason: "the access key was reset; open the new link" })}\n\n`);
			for (const s of this.streams) s.end();
			this.streams.clear();
		}
		this.token = next;
		try {
			this.tokenStamp = statSync(webKeyPath(this.cwd)).mtimeMs;
		} catch {
			this.tokenStamp = -1;
		}
		return next;
	}

	/** Replace the key: every link given out and every signed-in browser loses access. */
	resetKey(): void {
		accessKey(this.cwd, { reset: true });
		this.key();
	}

	origin(): string {
		return `http://127.0.0.1:${this.port}`;
	}

	/** The access links: for this machine, and for other hosts by each network address. */
	accessLinks(): AccessLinks {
		return accessLinks(this.port, this.key());
	}

	/**
	 * DNS rebinding: a page of another site can make the browser call this server only under a name
	 * of its own. So only an IP address of this machine is served as the host, never a name.
	 */
	private hostAllowed(host: string): boolean {
		const m = /^(\[[0-9a-fA-F:.]+\]|[0-9.]+):(\d+)$/.exec(host);
		if (!m || Number(m[2]) !== this.port) return false;
		const address = m[1]!.replace(/^\[|\]$/g, "").toLowerCase();
		return address === "127.0.0.1" || machineAddresses().some((a) => a.toLowerCase() === address);
	}

	/** Close the streams (telling the pages why), the connections, the database, and the record. Idempotent. */
	async stop(reason = "opencode-security stopped the web UI"): Promise<void> {
		const server = this.server;
		if (!server) return;
		this.server = undefined;
		this.broadcast(`event: bye\ndata: ${JSON.stringify({ reason })}\n\n`);
		for (const s of this.streams) s.end();
		this.streams.clear();
		if (this.poller) clearInterval(this.poller);
		if (this.heartbeat) clearInterval(this.heartbeat);
		removeWebRecord(this.cwd, this.instance);
		await new Promise<void>((resolve) => {
			server.close(() => resolve());
			for (const s of this.sockets) s.destroy();
		});
		this.records.close();
		this.seen = undefined;
	}

	/**
	 * Write this server's record again when it is gone (the user removed .opencode-security/): other
	 * processes find the server through it, and the sandbox refuses the port it names.
	 */
	ensureRecord(): void {
		if (!this.server || !this.record || readWebRecord(this.cwd)) return;
		try {
			writeWebRecord(this.cwd, this.record);
		} catch {
			// the next poll tries again
		}
	}

	/** The read-only connection, opened once the database exists, and opened again when its file is replaced. */
	private database(): Db | undefined {
		try {
			return this.records.get();
		} catch {
			return undefined;
		}
	}

	private poll(): void {
		this.key();
		this.ensureRecord();
		const db = this.database();
		let now = "none";
		if (db) {
			try {
				now = `${this.records.generation}:${dataVersion(db)}`;
			} catch {
				return;
			}
		}
		// Pages are told of every change: new records, another database, or none any more.
		if (now === this.seen) return;
		const first = this.seen === undefined;
		this.seen = now;
		if (!first) {
			this.version++;
			this.broadcast(`event: change\ndata: ${JSON.stringify({ version: this.version })}\n\n`);
		}
	}

	private broadcast(chunk: string): void {
		for (const s of this.streams) s.write(chunk);
	}

	private send(res: ServerResponse, status: number, body: unknown, extra: Record<string, string> = {}): void {
		const text = JSON.stringify(body);
		res.writeHead(status, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extra });
		res.end(text);
	}

	private fail(res: ServerResponse, status: number, code: string, message: string): void {
		this.send(res, status, { error: { code, message } });
	}

	private authFailure(): void {
		const now = Date.now();
		this.failures = this.failures.filter((t) => t > now - AUTH_WINDOW_MS);
		this.failures.push(now);
		if (this.failures.length > AUTH_FAILURE_LIMIT) this.blockedUntil = now + AUTH_WINDOW_MS;
	}

	private authorized(req: IncomingMessage): boolean {
		const header = req.headers.authorization ?? "";
		const m = /^Bearer (\S+)$/.exec(header);
		return !!m && sameSecret(m[1]!, this.key());
	}

	private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
		try {
			// DNS rebinding: only this exact host is served.
			const host = req.headers.host ?? "";
			if (!this.hostAllowed(host)) return this.fail(res, 421, "wrong_host", "this server answers only to an IP address of this machine, not to a host name");
			const url = new URL(req.url ?? "/", `http://${host}`);
			const path = url.pathname;
			if (path.startsWith("/api/")) return await this.handleApi(req, res, url);
			if (req.method !== "GET" && req.method !== "HEAD") return this.fail(res, 405, "method", "only GET is served here");
			// The page's own routes (/findings/41) get the page; anything with a file extension must be a known file.
			const asset = this.assets.get(path) ?? (/\.[a-z0-9]+$/i.test(path) ? undefined : this.assets.get("/index.html"));
			if (!asset) {
				res.writeHead(404, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
				return void res.end("Not found");
			}
			res.writeHead(200, {
				...SECURITY_HEADERS,
				"Content-Type": asset.type,
				"Cache-Control": asset.immutable ? "max-age=31536000, immutable" : "no-cache",
				"Content-Length": String(asset.body.length),
			});
			res.end(req.method === "HEAD" ? undefined : asset.body);
		} catch (error) {
			if (!res.headersSent) this.fail(res, 500, "internal", (error as Error).message);
			else res.end();
		}
	}

	private async handleApi(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
		const origin = req.headers.origin;
		if (origin !== undefined && origin !== url.origin) return this.fail(res, 403, "wrong_origin", "requests from other pages are refused");
		const path = url.pathname;
		if (path === "/api/ping" && req.method === "GET") return this.send(res, 200, { instance: this.instance });
		if (Date.now() < this.blockedUntil) return this.fail(res, 429, "too_many_attempts", "too many failed attempts; wait a minute");
		if (!this.authorized(req)) {
			this.authFailure();
			return this.fail(res, 401, "unauthorized", "this page has no access; open the link from /security-review web (or ocsec web)");
		}
		if (req.method !== "GET") return this.fail(res, 405, "method", "the web UI is read-only");
		if (path === "/api/events") return this.openStream(req, res);
		const db = this.database();
		if (path === "/api/meta") return this.reply(req, res, () => api.meta(db, this.cwd, this.opts.version));
		if (!db) return this.fail(res, 404, "no_records", "there are no review records in this directory yet");
		let m: RegExpExecArray | null;
		if (path === "/api/runs") return this.reply(req, res, () => api.runs(db));
		if ((m = /^\/api\/runs\/(\d+)\/status$/.exec(path))) return this.reply(req, res, () => api.runStatus(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/findings$/.exec(path))) return this.reply(req, res, () => api.findings(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/overview$/.exec(path))) return this.reply(req, res, () => api.overview(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/activity$/.exec(path)))
			return this.reply(req, res, () => api.activity(db, Number(m![1]), { since: url.searchParams.get("since"), before: url.searchParams.get("before") }));
		if ((m = /^\/api\/runs\/(\d+)\/constraints$/.exec(path))) return this.reply(req, res, () => api.constraints(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/refusals\/(\d+)$/.exec(path))) return this.reply(req, res, () => api.refusal(db, Number(m![1]), Number(m![2])));
		if ((m = /^\/api\/runs\/(\d+)\/findings\/(\d+)$/.exec(path))) return this.reply(req, res, () => api.finding(db, Number(m![1]), Number(m![2])));
		return this.fail(res, 404, "not_found", "no such API");
	}

	/** JSON with an ETag of its content; an unchanged resource ends with 304. */
	private reply(req: IncomingMessage, res: ServerResponse, build: () => unknown): void {
		let body: unknown;
		try {
			body = build();
		} catch (error) {
			if (error instanceof ApiError) return this.fail(res, error.status, error.code, error.message);
			return this.fail(res, 503, "database", `the review database could not be read: ${(error as Error).message}`);
		}
		const text = JSON.stringify(body);
		const etag = `"${hash(text)}"`;
		if (req.headers["if-none-match"] === etag) {
			res.writeHead(304, { ...SECURITY_HEADERS, ETag: etag, "Cache-Control": "no-store" });
			return void res.end();
		}
		res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ETag: etag });
		res.end(text);
	}

	private openStream(req: IncomingMessage, res: ServerResponse): void {
		if (this.streams.size >= MAX_STREAMS) return this.fail(res, 503, "too_many_streams", `at most ${MAX_STREAMS} pages can follow this directory at once`);
		res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-store", Connection: "keep-alive" });
		res.write(`event: hello\ndata: ${JSON.stringify({ instance: this.instance, version: this.version, now: new Date().toISOString() })}\n\n`);
		this.streams.add(res);
		req.on("close", () => this.streams.delete(res));
	}
}

function hash(text: string): string {
	return createHash("sha256").update(text).digest("base64url").slice(0, 22);
}

function readBody(req: IncomingMessage, max: number): Promise<string> {
	return new Promise((resolve, reject) => {
		let body = "";
		req.setEncoding("utf8");
		req.on("data", (d: string) => {
			body += d;
			if (body.length > max) {
				reject(new Error("request body too large"));
				req.destroy();
			}
		});
		req.on("end", () => resolve(body));
		req.on("error", reject);
	});
}
