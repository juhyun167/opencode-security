// The web UI server of one working directory (docs/web-ui/ARCHITECTURE.md). It runs inside the opencode
// process (or ocsec's, for "ocsec web"), listens on 0.0.0.0, reads the review database through its own read-only
// connection, and serves the page from files built into dist/web. There is no access key: whoever
// reaches the port can read the records and answer the questions that wait for the user (the one
// thing the page writes, through a connection of its own). Only an IP address of this machine is served as the host
// (DNS rebinding), and API calls from other pages are refused.
import { createHash, randomBytes } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { Socket } from "node:net";
import { join, normalize } from "node:path";
import { type Db, DbHandle } from "../core/db.ts";
import * as api from "./api.ts";
import { ApiError } from "./api.ts";
import { type AccessLinks, accessLinks, candidatePorts, machineAddresses, readWebRecord, removeWebRecord, type WebRecord, writeWebRecord } from "./instance.ts";

export const MAX_STREAMS = 8;
const MAX_ANSWER_BYTES = 16_384;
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

/** The database's change counter as this connection sees it: other connections' commits move it. */
function dataVersion(db: Db): number {
	return (db.prepare("PRAGMA data_version").get() as { data_version: number }).data_version;
}

/** Answers kept per database state (WebServer.reply). */
const MAX_KEPT_ANSWERS = 64;

export class WebServer {
	readonly instance = randomBytes(12).toString("hex");
	readonly cwd: string;
	private readonly opts: WebServerOptions;
	private readonly assets: Map<string, Asset>;
	private server: Server | undefined;
	private sockets = new Set<Socket>();
	private streams = new Set<ServerResponse>();
	/** The read-only connection; it follows the file, so removed records are not read on (ARCHITECTURE.md §3.3). */
	private readonly records: DbHandle;
	/** Opened with the first answer the page sends; everything else reads through records. */
	private readonly writer: DbHandle;
	private version = 0;
	/** What the last poll saw: no database, or a connection and its change counter. */
	private seen: string | undefined;
	/**
	 * Answers already built, by request path, for the database's state they were built from (the
	 * connection's generation and its change counter): every page open asks for the same paths on each
	 * change notice, and the Overview is costly to build.
	 */
	private answers = new Map<string, { text: string; etag: string }>();
	private answersOf = "";
	private record: WebRecord | undefined;
	private poller: ReturnType<typeof setInterval> | undefined;
	private heartbeat: ReturnType<typeof setInterval> | undefined;
	port = 0;

	constructor(opts: WebServerOptions) {
		this.opts = opts;
		this.cwd = opts.cwd;
		this.assets = loadAssets(opts.assetsDir);
		this.records = new DbHandle(opts.dbPath, { readOnly: true });
		this.writer = new DbHandle(opts.dbPath);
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
		this.poll();
		this.poller = setInterval(() => this.poll(), this.opts.pollMs ?? 500);
		this.poller.unref();
		this.heartbeat = setInterval(() => this.broadcast(": keep-alive\n\n"), HEARTBEAT_MS);
		this.heartbeat.unref();
		return this.port;
	}

	origin(): string {
		return `http://127.0.0.1:${this.port}`;
	}

	/** The addresses: for this machine, and for other hosts by each network address. */
	accessLinks(): AccessLinks {
		return accessLinks(this.port);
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
		this.writer.close();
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
		let m: RegExpExecArray | null;
		// The one thing the page writes: its answer to a question that waits for the user.
		if (req.method === "POST" && (m = /^\/api\/asks\/(\d+)\/answer$/.exec(path))) return await this.answer(req, res, Number(m[1]), origin);
		if (req.method !== "GET") return this.fail(res, 405, "method", "the web UI only reads, except for answers to questions");
		if (path === "/api/events") return this.openStream(req, res);
		const db = this.database();
		if (path === "/api/meta") return this.reply(req, res, () => api.meta(db, this.cwd, this.opts.version));
		if (!db) return this.fail(res, 404, "no_records", "there are no review records in this directory yet");
		if (path === "/api/asks") return this.reply(req, res, () => api.asks(db));
		if (path === "/api/runs") return this.reply(req, res, () => api.runs(db));
		if ((m = /^\/api\/runs\/(\d+)\/status$/.exec(path))) return this.reply(req, res, () => api.runStatus(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/findings$/.exec(path))) return this.reply(req, res, () => api.findings(db, Number(m![1])), db, path);
		if ((m = /^\/api\/runs\/(\d+)\/overview$/.exec(path))) return this.reply(req, res, () => api.overview(db, Number(m![1])), db, path);
		if ((m = /^\/api\/runs\/(\d+)\/activity$/.exec(path)))
			return this.reply(req, res, () => api.activity(db, Number(m![1]), { since: url.searchParams.get("since"), before: url.searchParams.get("before") }), db, path + url.search);
		if ((m = /^\/api\/runs\/(\d+)\/constraints$/.exec(path))) return this.reply(req, res, () => api.constraints(db, Number(m![1])));
		if ((m = /^\/api\/runs\/(\d+)\/refusals\/(\d+)$/.exec(path))) return this.reply(req, res, () => api.refusal(db, Number(m![1]), Number(m![2])));
		if ((m = /^\/api\/runs\/(\d+)\/findings\/(\d+)$/.exec(path))) return this.reply(req, res, () => api.finding(db, Number(m![1]), Number(m![2])));
		return this.fail(res, 404, "not_found", "no such API");
	}

	/**
	 * POST /api/asks/<id>/answer: only from this page (the Origin must be the server's own, which other
	 * sites cannot forge), as JSON, and small. Whoever can open the page can answer; see LINK_NOTE.
	 */
	private async answer(req: IncomingMessage, res: ServerResponse, id: number, origin: string | undefined): Promise<void> {
		if (origin === undefined) return this.fail(res, 403, "wrong_origin", "answers are taken from the web UI's own page only");
		if (!/^application\/json\b/i.test(req.headers["content-type"] ?? "")) return this.fail(res, 415, "not_json", "the answer must be JSON");
		let body: unknown;
		try {
			body = JSON.parse(await readBody(req, MAX_ANSWER_BYTES));
		} catch (error) {
			if (/too large/.test((error as Error).message)) return this.fail(res, 413, "too_large", "the answer is too large");
			return this.fail(res, 400, "bad_answer", "the answer is not valid JSON");
		}
		try {
			// Never creates the database: there is nothing to answer without one.
			const db = this.writer.peek();
			if (!db) throw new ApiError(404, "not_found", "there are no review records in this directory yet");
			this.send(res, 200, api.answer(db, id, body));
		} catch (error) {
			if (error instanceof ApiError) return this.fail(res, error.status, error.code, error.message);
			this.fail(res, 503, "database", `the answer could not be written: ${(error as Error).message}`);
		}
	}

	/**
	 * JSON with an ETag of its content; an unchanged resource ends with 304. With a `key`, the answer is
	 * kept until the database changes (its connection or PRAGMA data_version), and asked again it is not
	 * built again.
	 */
	private reply(req: IncomingMessage, res: ServerResponse, build: () => unknown, db?: Db, key?: string): void {
		let kept: { text: string; etag: string } | undefined;
		if (db && key) {
			try {
				const v = `${this.records.generation}:${dataVersion(db)}`;
				if (v !== this.answersOf) {
					this.answers.clear();
					this.answersOf = v;
				}
				kept = this.answers.get(key);
			} catch {
				key = undefined;
			}
		}
		if (!kept) {
			let body: unknown;
			try {
				body = build();
			} catch (error) {
				if (error instanceof ApiError) return this.fail(res, error.status, error.code, error.message);
				return this.fail(res, 503, "database", `the review database could not be read: ${(error as Error).message}`);
			}
			const json = JSON.stringify(body);
			kept = { text: json, etag: `"${hash(json)}"` };
			// Activity cursors make many paths; a busy version keeps the last few dozen.
			if (db && key) {
				if (this.answers.size >= MAX_KEPT_ANSWERS) this.answers.delete(this.answers.keys().next().value!);
				this.answers.set(key, kept);
			}
		}
		const { text, etag } = kept;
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
