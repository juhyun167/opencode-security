// Web research tools of workers (docs/DESIGN.md §28.2): another extension's web_search and
// fetch_content, loaded into workers. They run in the worker's pi process, outside the sandbox, so
// the rules of engagement do not see their connections. They are for public information only:
// a fetch of a review target, of a host the rules name, or of a private address is refused here,
// as are the options that would hand the user's browser cookies or another proxy to the tool.
import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
import type { Scope } from "../core/store.ts";
import { canonicalHost, isLoopbackHost, type Policy, rulesNaming } from "./policy.ts";

/** Tools of a web extension that workers get, by their default names (pi-web-access). */
export const WEB_TOOLS = ["web_search", "fetch_content", "get_search_content"] as const;
/** Web tools that fetch a URL the model names. */
export const WEB_FETCH_TOOLS = ["fetch_content", "source_check"] as const;

const PRIVATE = new BlockList();
for (const [net, bits] of [
	["0.0.0.0", 8],
	["10.0.0.0", 8],
	["100.64.0.0", 10],
	["127.0.0.0", 8],
	["169.254.0.0", 16],
	["172.16.0.0", 12],
	["192.168.0.0", 16],
] as const)
	PRIVATE.addSubnet(net, bits, "ipv4");
for (const [net, bits] of [
	["::", 128],
	["::1", 128],
	["fc00::", 7],
	["fe80::", 10],
] as const)
	PRIVATE.addSubnet(net, bits, "ipv6");

/** Loopback, private, link-local, carrier-grade NAT, and unique-local addresses. */
export function isPrivateAddress(address: string): boolean {
	const a = canonicalHost(address);
	const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(a)?.[1];
	if (mapped) return PRIVATE.check(mapped, "ipv4");
	const family = isIP(a);
	return family === 4 ? PRIVATE.check(a, "ipv4") : family === 6 ? PRIVATE.check(a, "ipv6") : false;
}

/** Host names of the scope's targets (locators that are URLs or host[:port]). */
export function scopeHosts(scope: Pick<Scope, "targets"> | undefined): string[] {
	const out = new Set<string>();
	for (const t of scope?.targets ?? []) {
		const locator = String((t as { locator?: unknown }).locator ?? "").trim();
		let host: string | undefined;
		if (/^[a-z][a-z0-9+.-]*:\/\//i.test(locator)) {
			try {
				host = new URL(locator).hostname;
			} catch {
				host = undefined;
			}
		} else host = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(:\d+)?(\/|$)/i.exec(locator)?.[1];
		if (host && (host.includes(".") || host.includes(":") || host === "localhost")) out.add(canonicalHost(host));
	}
	return [...out];
}

export interface WebGuardContext {
	policy: Policy | undefined;
	scope: Pick<Scope, "targets"> | undefined;
	/** Addresses of a host name; empty when it does not resolve. */
	resolve?: (host: string) => Promise<string[]>;
}

const defaultResolve = async (host: string): Promise<string[]> => {
	try {
		return (await lookup(host, { all: true, verbatim: true })).map((a) => a.address);
	} catch {
		return [];
	}
};

const USE_INSTEAD = "Web tools are for public information. Reach review targets with bash (curl) or the browser, where the rules of engagement apply.";

function urlsOf(input: Record<string, unknown>): string[] {
	const list = [input.url, ...(Array.isArray(input.urls) ? input.urls : [])];
	return list.filter((u): u is string => typeof u === "string" && u.trim() !== "").map((u) => u.trim());
}

function hostOf(url: string): string | undefined {
	// Local file paths (fetch_content reads local videos and PDFs) are not network fetches.
	if (url.startsWith("/") || url.startsWith("./") || url.startsWith("~")) return undefined;
	try {
		const u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(url) && !/^[a-z0-9.-]+:\d+/i.test(url) ? url : `https://${url}`);
		if (u.protocol === "file:") return undefined;
		return u.hostname ? canonicalHost(u.hostname) : undefined;
	} catch {
		return undefined;
	}
}

/** Why a web tool call must not run, or undefined. */
export async function webToolRefusal(toolName: string, rawInput: unknown, ctx: WebGuardContext): Promise<string | undefined> {
	const input = (rawInput ?? {}) as Record<string, unknown>;
	if (input.proxy !== undefined) return `opencode-security: do not set proxy on ${toolName}; web tools use their own connection.`;
	if (!(WEB_FETCH_TOOLS as readonly string[]).includes(toolName)) return undefined;
	if (input.auth !== undefined && input.auth !== false) return `opencode-security: auth is not available to review workers (it would send the user's browser cookies). ${USE_INSTEAD}`;
	const targets = new Set(scopeHosts(ctx.scope));
	const resolve = ctx.resolve ?? defaultResolve;
	for (const url of urlsOf(input)) {
		const host = hostOf(url);
		if (!host) continue;
		const addresses = isIP(host) ? [host] : await resolve(host);
		let why: string | undefined;
		if (isLoopbackHost(host) || addresses.some(isPrivateAddress)) why = "a local or private address";
		else if (targets.has(host)) why = "a review target";
		else {
			const rules = rulesNaming(ctx.policy, host, addresses);
			if (rules.length) why = `a host the rules of engagement name (${rules.map((r) => r.id).join(", ")})`;
		}
		if (why) return `opencode-security: ${toolName} refused ${url}: ${host} is ${why}. ${USE_INSTEAD}`;
	}
	return undefined;
}
