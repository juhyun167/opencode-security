// Component locator parsing and natural-key normalization. See docs/DESIGN.md §4.3.
//
// Workers pass raw locators; the server derives a canonical natural key so the same
// endpoint, file, or function recorded by different workers (or runs) maps to one row.
// Each parsed locator may also name its implied parent (endpoint -> origin, function -> file),
// which the store creates on demand.
import { createHash } from "node:crypto";
import { closeSync, openSync, readSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";

export const COMPONENT_KINDS = [
	"web.origin",
	"web.endpoint",
	"web.parameter",
	"code.repository",
	"code.file",
	"code.function",
	"code.dependency",
	"mobile.app",
	"mobile.component",
	"binary.file",
	"binary.function",
] as const;
export type ComponentKind = (typeof COMPONENT_KINDS)[number];
export type ComponentCategory = "web" | "code" | "mobile" | "binary";

export const COMPONENT_RELATIONS = ["implemented_by", "calls", "depends_on", "built_from", "exposes"] as const;
export type ComponentRelation = (typeof COMPONENT_RELATIONS)[number];

export interface ParsedComponent {
	kind: ComponentKind;
	category: ComponentCategory;
	naturalKey: string;
	name: string;
	attrs: Record<string, unknown>;
	/** Implied parent, created first when the caller did not supply one. */
	parent?: { kind: ComponentKind; locator: string };
}

export interface ParseContext {
	/** Working directory of the review (relative code paths resolve against it). */
	cwd: string;
	/** Natural key of an explicitly supplied parent, when the caller gave one. */
	parentKey?: string;
	parentKind?: ComponentKind;
}

export function isComponentKind(value: string): value is ComponentKind {
	return (COMPONENT_KINDS as readonly string[]).includes(value);
}

export function categoryOf(kind: ComponentKind): ComponentCategory {
	return kind.split(".")[0] as ComponentCategory;
}

const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT", "ANY", "WS"]);
const PARAM_LOCATIONS = new Set(["query", "path", "header", "cookie", "body"]);
const MOBILE_COMPONENT_TYPES = new Set(["activity", "service", "receiver", "provider", "deeplink", "extension", "intent-filter", "url-scheme"]);

export class LocatorError extends Error {}

export function parseComponent(kind: ComponentKind, locator: string, ctx: ParseContext): ParsedComponent {
	const raw = locator.trim();
	if (!raw) throw new LocatorError(`${kind}: locator is empty`);
	switch (kind) {
		case "web.origin":
			return webOrigin(raw);
		case "web.endpoint":
			return webEndpoint(raw, ctx);
		case "web.parameter":
			return webParameter(raw, ctx);
		case "code.repository":
			return codeRepository(raw, ctx);
		case "code.file":
			return codeFile(raw, ctx);
		case "code.function":
			return codeFunction(raw, ctx);
		case "code.dependency":
			return codeDependency(raw);
		case "mobile.app":
			return mobileApp(raw);
		case "mobile.component":
			return mobileComponent(raw);
		case "binary.file":
			return binaryFile(raw, ctx);
		case "binary.function":
			return binaryFunction(raw, ctx);
	}
}

// ── web ─────────────────────────────────────────────────────────

function normalizeOrigin(input: string): { origin: string; url: URL } {
	let url: URL;
	try {
		url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`);
	} catch {
		throw new LocatorError(`invalid URL: ${input}`);
	}
	const scheme = url.protocol.replace(/:$/, "").toLowerCase();
	const defaultPort = scheme === "https" || scheme === "wss" ? "443" : scheme === "http" || scheme === "ws" ? "80" : "";
	const port = url.port || defaultPort;
	const host = url.hostname.toLowerCase();
	return { origin: `${scheme}://${host}${port ? `:${port}` : ""}`, url };
}

const ID_SEGMENT = /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,})$/i;

function templatePath(pathname: string): string {
	const segments = pathname.split("/").map((segment) => {
		if (!segment) return segment;
		let decoded = segment;
		try {
			decoded = decodeURIComponent(segment);
		} catch {
			// keep raw
		}
		if (/^\{.+\}$/.test(decoded) || /^:[A-Za-z_]\w*$/.test(decoded)) return `{${decoded.replace(/^[{:]|\}$/g, "")}}`;
		return ID_SEGMENT.test(decoded) ? "{id}" : decoded;
	});
	let path = segments.join("/") || "/";
	if (path.length > 1 && path.endsWith("/")) path = path.slice(0, -1);
	return path.startsWith("/") ? path : `/${path}`;
}

function webOrigin(raw: string): ParsedComponent {
	const { origin } = normalizeOrigin(raw);
	return { kind: "web.origin", category: "web", naturalKey: origin, name: origin, attrs: {} };
}

function splitMethod(raw: string): { method: string; rest: string } {
	const match = /^([A-Za-z]+)\s+(.+)$/.exec(raw);
	if (match && HTTP_METHODS.has(match[1]!.toUpperCase())) return { method: match[1]!.toUpperCase(), rest: match[2]!.trim() };
	return { method: "ANY", rest: raw };
}

/** Origin used for path-only endpoints (source review without a known host). */
export const UNSPECIFIED_ORIGIN = "app://unspecified";

function webEndpoint(raw: string, ctx: ParseContext): ParsedComponent {
	const { method, rest } = splitMethod(raw);
	// "/orders/:id" (no host): place it under the explicit web.origin parent, else a placeholder origin.
	const base = ctx.parentKind === "web.origin" && ctx.parentKey ? ctx.parentKey : UNSPECIFIED_ORIGIN;
	const { origin, url } = normalizeOrigin(rest.startsWith("/") ? `${base}${rest}` : rest);
	const path = templatePath(url.pathname);
	const key = `${method} ${origin}${path}`;
	return {
		kind: "web.endpoint",
		category: "web",
		naturalKey: key,
		name: `${method} ${path}`,
		attrs: { method, path },
		parent: { kind: "web.origin", locator: origin },
	};
}

function webParameter(raw: string, ctx: ParseContext): ParsedComponent {
	const hash = raw.lastIndexOf("#");
	if (hash <= 0) throw new LocatorError(`web.parameter locator must be "<METHOD URL>#<location>:<name>", got: ${raw}`);
	const endpoint = webEndpoint(raw.slice(0, hash), ctx.parentKind === "web.origin" ? ctx : { cwd: ctx.cwd });
	const spec = raw.slice(hash + 1);
	const colon = spec.indexOf(":");
	const location = (colon === -1 ? "query" : spec.slice(0, colon)).toLowerCase();
	const name = colon === -1 ? spec : spec.slice(colon + 1);
	if (!PARAM_LOCATIONS.has(location)) throw new LocatorError(`web.parameter location must be one of ${[...PARAM_LOCATIONS].join(", ")}`);
	if (!name) throw new LocatorError("web.parameter name is empty");
	return {
		kind: "web.parameter",
		category: "web",
		naturalKey: `${endpoint.naturalKey}#${location}:${name}`,
		name: `${location}:${name}`,
		attrs: { location, name },
		parent: { kind: "web.endpoint", locator: endpoint.naturalKey },
	};
}

// ── code ────────────────────────────────────────────────────────

function isRemote(raw: string): boolean {
	return /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) || /^git@/.test(raw);
}

function repoKey(raw: string, cwd: string): { key: string; name: string; path?: string } {
	if (isRemote(raw)) {
		const cleaned = raw.trim().replace(/\.git$/, "").replace(/\/+$/, "").toLowerCase();
		return { key: `repo:${cleaned}`, name: cleaned.split(/[/:]/).pop() ?? cleaned };
	}
	const abs = resolve(cwd, raw.replace(/^repo:/, ""));
	return { key: `repo:${abs}`, name: abs.split("/").pop() || abs, path: abs };
}

function codeRepository(raw: string, ctx: ParseContext): ParsedComponent {
	const repo = repoKey(raw, ctx.cwd);
	return {
		kind: "code.repository",
		category: "code",
		naturalKey: repo.key,
		name: repo.name,
		attrs: repo.path ? { path: repo.path } : { url: raw },
	};
}

/** Repository key a code.file belongs to: the explicit parent, else the review working directory. */
function fileRepo(ctx: ParseContext): { key: string; path?: string; locator: string } {
	if (ctx.parentKind === "code.repository" && ctx.parentKey) {
		const path = ctx.parentKey.startsWith("repo:/") ? ctx.parentKey.slice("repo:".length) : undefined;
		return { key: ctx.parentKey, path, locator: path ?? ctx.parentKey.slice("repo:".length) };
	}
	return { key: `repo:${resolve(ctx.cwd)}`, path: resolve(ctx.cwd), locator: resolve(ctx.cwd) };
}

function codeFile(raw: string, ctx: ParseContext): ParsedComponent {
	const repo = fileRepo(ctx);
	let rel = raw.replace(/^\.\//, "");
	if (repo.path && isAbsolute(raw)) rel = relative(repo.path, raw);
	else if (repo.path && !isAbsolute(raw)) rel = relative(repo.path, resolve(ctx.cwd, raw));
	if (rel.startsWith("..")) {
		// Outside the repository: key by absolute path under its own pseudo-repo.
		const abs = resolve(ctx.cwd, raw);
		return {
			kind: "code.file",
			category: "code",
			naturalKey: `file:${abs}`,
			name: abs,
			attrs: { path: abs },
		};
	}
	return {
		kind: "code.file",
		category: "code",
		naturalKey: `${repo.key}:${rel}`,
		name: rel,
		attrs: { path: rel },
		parent: { kind: "code.repository", locator: repo.locator },
	};
}

function codeFunction(raw: string, ctx: ParseContext): ParsedComponent {
	const hash = raw.lastIndexOf("#");
	if (ctx.parentKind === "code.file" && ctx.parentKey && hash === -1) {
		return {
			kind: "code.function",
			category: "code",
			naturalKey: `${ctx.parentKey}#${raw}`,
			name: raw,
			attrs: { symbol: raw },
		};
	}
	if (hash <= 0) throw new LocatorError(`code.function locator must be "<file path>#<qualified name>", got: ${raw}`);
	const file = codeFile(raw.slice(0, hash), ctx);
	const symbol = raw.slice(hash + 1);
	return {
		kind: "code.function",
		category: "code",
		naturalKey: `${file.naturalKey}#${symbol}`,
		name: symbol,
		attrs: { symbol, file: file.name },
		parent: { kind: "code.file", locator: raw.slice(0, hash) },
	};
}

function codeDependency(raw: string): ParsedComponent {
	const match = /^([a-z0-9_.-]+):(.+?)(?:@([^@]+))?$/i.exec(raw);
	if (!match) throw new LocatorError(`code.dependency locator must be "<ecosystem>:<name>@<version>", got: ${raw}`);
	const [, ecosystem, name, version] = match;
	const eco = ecosystem!.toLowerCase();
	return {
		kind: "code.dependency",
		category: "code",
		naturalKey: `dep:${eco}:${name}${version ? `@${version}` : ""}`,
		name: `${name}${version ? `@${version}` : ""}`,
		attrs: { ecosystem: eco, package: name, ...(version ? { version } : {}) },
	};
}

// ── mobile ──────────────────────────────────────────────────────

function mobileApp(raw: string): ParsedComponent {
	const match = /^(android|ios):([A-Za-z0-9_.-]+)$/i.exec(raw);
	if (!match) throw new LocatorError(`mobile.app locator must be "android:<package>" or "ios:<bundle id>", got: ${raw}`);
	const platform = match[1]!.toLowerCase();
	return {
		kind: "mobile.app",
		category: "mobile",
		naturalKey: `app:${platform}:${match[2]}`,
		name: match[2]!,
		attrs: { platform, id: match[2] },
	};
}

function mobileComponent(raw: string): ParsedComponent {
	const parts = raw.split(":");
	if (parts.length < 4) throw new LocatorError(`mobile.component locator must be "<platform>:<app id>:<type>:<name>", got: ${raw}`);
	const app = mobileApp(`${parts[0]}:${parts[1]}`);
	const type = parts[2]!.toLowerCase();
	const name = parts.slice(3).join(":");
	if (!MOBILE_COMPONENT_TYPES.has(type)) throw new LocatorError(`mobile.component type must be one of ${[...MOBILE_COMPONENT_TYPES].join(", ")}`);
	return {
		kind: "mobile.component",
		category: "mobile",
		naturalKey: `${app.naturalKey}:${type}:${name}`,
		name: `${type} ${name}`,
		attrs: { type, name },
		parent: { kind: "mobile.app", locator: `${parts[0]}:${parts[1]}` },
	};
}

// ── binary ──────────────────────────────────────────────────────

const HASH_LIMIT_BYTES = 512 * 1024 * 1024;

function sha256File(path: string): string | undefined {
	try {
		const st = statSync(path);
		if (!st.isFile() || st.size > HASH_LIMIT_BYTES) return undefined;
		const hash = createHash("sha256");
		const fd = openSync(path, "r");
		try {
			const buffer = Buffer.allocUnsafe(1 << 20);
			for (;;) {
				const n = readSync(fd, buffer, 0, buffer.length, null);
				if (n <= 0) break;
				hash.update(buffer.subarray(0, n));
			}
		} finally {
			closeSync(fd);
		}
		return hash.digest("hex");
	} catch {
		return undefined;
	}
}

function binaryFile(raw: string, ctx: ParseContext): ParsedComponent {
	if (/^sha256:[0-9a-f]{64}$/i.test(raw)) {
		const digest = raw.slice(7).toLowerCase();
		return { kind: "binary.file", category: "binary", naturalKey: `sha256:${digest}`, name: `sha256:${digest.slice(0, 12)}`, attrs: { sha256: digest } };
	}
	const abs = resolve(ctx.cwd, raw);
	const digest = sha256File(abs);
	return {
		kind: "binary.file",
		category: "binary",
		naturalKey: digest ? `sha256:${digest}` : `path:${abs}`,
		name: abs.split("/").pop() || abs,
		attrs: { path: abs, ...(digest ? { sha256: digest } : {}) },
	};
}

function binaryFunction(raw: string, ctx: ParseContext): ParsedComponent {
	const hash = raw.lastIndexOf("#");
	const at = raw.lastIndexOf("@0x");
	const split = hash > 0 ? hash : at > 0 ? at : -1;
	if (ctx.parentKind === "binary.file" && ctx.parentKey && split === -1) {
		return { kind: "binary.function", category: "binary", naturalKey: `${ctx.parentKey}#${raw}`, name: raw, attrs: { symbol: raw } };
	}
	if (split <= 0) throw new LocatorError(`binary.function locator must be "<binary path>#<symbol>" or "<binary path>@0x<address>", got: ${raw}`);
	const fileLocator = raw.slice(0, split);
	const file = binaryFile(fileLocator, ctx);
	const symbol = raw.slice(split + (hash > 0 ? 1 : 0));
	return {
		kind: "binary.function",
		category: "binary",
		naturalKey: `${file.naturalKey}#${symbol.toLowerCase().startsWith("@0x") ? symbol.slice(1).toLowerCase() : symbol}`,
		name: symbol,
		attrs: { symbol },
		parent: { kind: "binary.file", locator: fileLocator },
	};
}
