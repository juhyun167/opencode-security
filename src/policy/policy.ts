// Rules of engagement as a machine-checkable policy, and the deterministic decision functions that
// enforce it. See docs/DESIGN.md §15.
//
// A policy is a list of rules plus advisories. Every rule names one enforceable action:
//   net.connect   outbound connection from a sandboxed command, by host and port
//   http.request  HTTP request to a host, by method and path (docs/DESIGN.md §16)
//   browser.use   workers may drive a headless browser (docs/DESIGN.md §26); no destination: the
//                 browser's traffic is decided by the two network actions like any other command's
//   ghidra.use    workers may analyze binaries with Ghidra (docs/DESIGN.md §8); no destination: the
//                 Ghidra server runs outside the sandbox, and workers reach it only through
//                 opencode-security's own tools
// Decision for a request: any matching deny rule denies; otherwise any matching allow rule allows;
// otherwise the request is denied. Rule order does not matter, and the same input always gives
// the same decision and the same rule id. Rules and advisories the user switched off are kept in
// the policy but take no part in decisions.
// Advisories are requirements that cannot be decided mechanically; they reach the model as text only.
// Local file access is not part of the policy: commands and file tools read and write as the user
// can, except for the review's own record files (see recordWriteRefusal).
import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { BlockList, isIP } from "node:net";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

export const POLICY_ACTIONS = ["net.connect", "http.request", "browser.use", "ghidra.use"] as const;
export type PolicyAction = (typeof POLICY_ACTIONS)[number];
/** Actions that give workers a tool rather than decide a destination; they have no other fields. */
export const TOOL_ACTIONS: readonly PolicyAction[] = ["browser.use", "ghidra.use"];
export type PolicyEffect = "allow" | "deny";

/** Actions earlier versions accepted; rules with them are refused on input and ignored when stored. */
const RETIRED_ACTIONS = ["fs.read", "fs.write"];
const MAX_RULES = 100;

export interface PolicyRuleInput {
	effect: PolicyEffect;
	action: PolicyAction;
	/** net.connect: exact name, IP literal, "*.example.com", or "*". */
	host?: string;
	/** net.connect: IPv4 or IPv6 range, e.g. "10.0.0.0/8". */
	cidr?: string;
	/** Comma-separated ports and ranges, e.g. "80,443,8000-8100". Omit for all ports. */
	ports?: string;
	/** http.request: method names, e.g. ["GET", "HEAD"]. Omit for all methods. */
	methods?: string[];
	// http.request: path patterns. "*" is one segment, a trailing "**" is the rest. Omit for all paths.
	paths?: string[];
	/** Switched off by the user (control panel). Kept for display; never matches. */
	disabled?: boolean;
	note?: string;
}

export interface PolicyRule extends PolicyRuleInput {
	id: string;
}

export interface PolicyInput {
	rules: PolicyRuleInput[];
	advisories?: string[];
	advisories_off?: string[];
}

export interface Policy {
	rules: PolicyRule[];
	advisories: string[];
	/** Advisories the user switched off (control panel): kept for display, not given to the model. */
	advisories_off: string[];
}

/** Rules that take part in decisions. */
export function activeRules(policy: Policy | undefined): PolicyRule[] {
	return (policy?.rules ?? []).filter((r) => !r.disabled);
}

/** Rules that decide network access (every action but the tool actions). */
function networkRules(policy: Policy | undefined): PolicyRule[] {
	return activeRules(policy).filter((r) => !TOOL_ACTIONS.includes(r.action));
}

/** True when an active allow rule for the tool action exists and no active deny rule for it. */
function toolAllowed(policy: Policy | undefined, action: PolicyAction): boolean {
	const rules = activeRules(policy).filter((r) => r.action === action);
	return rules.some((r) => r.effect === "allow") && !rules.some((r) => r.effect === "deny");
}

/** True when an active allow browser.use rule exists and no active deny browser.use rule. */
export function browserAllowed(policy: Policy | undefined): boolean {
	return toolAllowed(policy, "browser.use");
}

/** True when an active allow ghidra.use rule exists and no active deny ghidra.use rule. */
export function ghidraAllowed(policy: Policy | undefined): boolean {
	return toolAllowed(policy, "ghidra.use");
}

/** True when the policy has an active HTTP rule, so traffic must go through request inspection. */
export function needsInspection(policy: Policy | undefined): boolean {
	return activeRules(policy).some((r) => r.action === "http.request");
}

export interface Decision {
	allowed: boolean;
	/** Rule that decided; undefined when the default applied. */
	ruleId?: string;
	reason: string;
}

export class PolicyError extends Error {}

// ── validation ──────────────────────────────────────────────────

function fail(message: string): never {
	throw new PolicyError(message);
}

/** Normalize a host for comparison: lower case, no brackets, no trailing dot. */
export function canonicalHost(host: string): string {
	return host.trim().toLowerCase().replace(/^\[(.*)\]$/, "$1").replace(/\.$/, "");
}

const LOOPBACK = new BlockList();
LOOPBACK.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK.addAddress("::1", "ipv6");

/** localhost, *.localhost, 127.0.0.0/8 and ::1 all name this machine's loopback interface. */
export function isLoopbackHost(host: string): boolean {
	const h = canonicalHost(host);
	if (h === "localhost" || h.endsWith(".localhost")) return true;
	const family = isIP(h);
	if (family === 4) return LOOPBACK.check(h, "ipv4");
	if (family === 6) return LOOPBACK.check(h, "ipv6") || /^::ffff:127\./.test(h);
	return false;
}

const HOST_PATTERN = /^(\*|(\*\.)?[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*)$/;

function validHost(host: string): string {
	const h = canonicalHost(host);
	if (!h) fail("host is empty");
	if (isIP(h)) return h;
	if (!HOST_PATTERN.test(h)) fail(`host "${host}" must be an exact name, an IP address, "*.domain", or "*" (no other wildcards, no scheme, no port)`);
	return h;
}

interface PortRange {
	from: number;
	to: number;
}

export function parsePorts(spec: string): PortRange[] {
	const parts = spec.split(",").map((p) => p.trim()).filter(Boolean);
	if (!parts.length) fail("ports is empty; omit it to cover all ports");
	return parts.map((p) => {
		const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p);
		if (!m) fail(`ports entry "${p}" must be a number or a range like 8000-8100`);
		const from = Number(m[1]);
		const to = m[2] === undefined ? from : Number(m[2]);
		if (from < 1 || to > 65535 || from > to) fail(`ports entry "${p}" is outside 1-65535 or reversed`);
		return { from, to };
	});
}

function parseCidr(cidr: string): { list: BlockList; text: string } {
	const m = /^([^/]+)\/(\d{1,3})$/.exec(cidr.trim());
	if (!m) fail(`cidr "${cidr}" must look like 10.0.0.0/8 or fd00::/8`);
	const addr = canonicalHost(m[1]!);
	const family = isIP(addr);
	const bits = Number(m[2]);
	if (!family) fail(`cidr "${cidr}" does not start with an IP address`);
	if (bits > (family === 4 ? 32 : 128)) fail(`cidr "${cidr}" has too many prefix bits`);
	const list = new BlockList();
	list.addSubnet(addr, bits, family === 4 ? "ipv4" : "ipv6");
	return { list, text: `${addr}/${bits}` };
}

/**
 * A policy read back from the database. Rules of retired actions (file rules) are dropped; the
 * remaining rules keep the ids they were approved with.
 */
export function storedPolicy(input: PolicyInput): Policy {
	const kept = (Array.isArray(input?.rules) ? input.rules : [])
		.map((r, i) => ({ r, id: (r as PolicyRule)?.id ?? `R${i + 1}` }))
		.filter(({ r }) => !RETIRED_ACTIONS.includes(String(r?.action)));
	const policy = validatePolicy({ rules: kept.map((k) => k.r), advisories: input?.advisories ?? [], advisories_off: input?.advisories_off ?? [] });
	policy.rules.forEach((rule, i) => {
		rule.id = kept[i]!.id;
	});
	return policy;
}

/** Validate and normalize a policy, assigning rule ids R1, R2, ... in input order. */
export function validatePolicy(input: PolicyInput): Policy {
	if (!input || !Array.isArray(input.rules)) fail("rules must be an array");
	if (input.rules.length > MAX_RULES) fail(`at most ${MAX_RULES} rules`);
	const rules = input.rules.map((r, i): PolicyRule => {
		const where = `rules[${i}]`;
		if (!r || typeof r !== "object") fail(`${where} must be an object`);
		if (r.effect !== "allow" && r.effect !== "deny") fail(`${where}.effect must be "allow" or "deny"`);
		if (RETIRED_ACTIONS.includes(String(r.action)))
			fail(`${where}.action "${r.action}": file rules are not supported; local file access is not restricted by the policy. Remove this rule (put a file-handling requirement in advisories if the user stated one).`);
		if (!(POLICY_ACTIONS as readonly string[]).includes(r.action)) fail(`${where}.action must be ${POLICY_ACTIONS.join(", ")}`);
		const note = typeof r.note === "string" && r.note.trim() ? r.note.trim() : undefined;
		const id = `R${i + 1}`;
		try {
			if (TOOL_ACTIONS.includes(r.action)) {
				if (r.host !== undefined || r.cidr !== undefined || r.ports !== undefined || r.methods !== undefined || r.paths !== undefined)
					fail(
						r.action === "browser.use"
							? "browser.use has no destination fields: the browser's traffic follows the net.connect and http.request rules"
							: "ghidra.use has no destination fields: it gives workers the Ghidra tools as a whole",
					);
				const rule: PolicyRule = { id, effect: r.effect, action: r.action };
				if (note) rule.note = note;
				if (r.disabled === true) rule.disabled = true;
				return rule;
			}
			if ((r.host === undefined) === (r.cidr === undefined)) fail("give exactly one of host or cidr");
			const rule: PolicyRule = { id, effect: r.effect, action: r.action };
			if (r.host !== undefined) rule.host = validHost(String(r.host));
			if (r.cidr !== undefined) rule.cidr = parseCidr(String(r.cidr)).text;
			if (r.ports !== undefined && r.ports !== null && String(r.ports).trim() !== "") {
				parsePorts(String(r.ports));
				rule.ports = String(r.ports).replace(/\s+/g, "");
			}
			if (r.action === "http.request") {
				const methods = validMethods(r.methods);
				const paths = validPaths(r.paths);
				if (!methods && !paths) fail("give methods, paths, or both; to cover every request to the host use a net.connect rule instead");
				if (methods) rule.methods = methods;
				if (paths) rule.paths = paths;
			} else if (r.methods !== undefined || r.paths !== undefined) fail("methods and paths are only for http.request rules");
			if (note) rule.note = note;
			if (r.disabled === true) rule.disabled = true;
			return rule;
		} catch (error) {
			throw new PolicyError(`${where} (${r.effect} ${r.action}): ${(error as Error).message}`);
		}
	});
	const advisories = [...new Set((input.advisories ?? []).map((a) => String(a).trim()).filter(Boolean))];
	const advisories_off = [...new Set((input.advisories_off ?? []).map((a) => String(a).trim()))].filter((a) => advisories.includes(a));
	return { rules, advisories, advisories_off };
}

/** Advisories given to the model (those the user did not switch off). */
export function activeAdvisories(policy: Policy | undefined): string[] {
	return (policy?.advisories ?? []).filter((a) => !policy!.advisories_off.includes(a));
}

const METHOD_PATTERN = /^[A-Z][A-Z0-9_-]{0,31}$/;

function validMethods(input: unknown): string[] | undefined {
	if (input === undefined || input === null) return undefined;
	if (!Array.isArray(input)) fail('methods must be a list such as ["GET", "HEAD"]');
	const out = [...new Set((input as unknown[]).map((m) => String(m).trim().toUpperCase()).filter(Boolean))];
	if (!out.length || out.includes("*")) return undefined;
	for (const m of out) if (!METHOD_PATTERN.test(m)) fail(`method "${m}" is not an HTTP method name`);
	return out;
}

function validPaths(input: unknown): string[] | undefined {
	if (input === undefined || input === null) return undefined;
	if (!Array.isArray(input)) fail('paths must be a list such as ["/admin/**"]');
	const out: string[] = [];
	for (const raw of input as unknown[]) {
		const p = String(raw).trim();
		if (!p) continue;
		if (!p.startsWith("/")) fail(`path "${p}" must start with "/" (give the host in the host field)`);
		if (/[%?#;\\\s]/.test(p)) fail(`path "${p}" must be a plain path pattern: no query, fragment, percent-encoding, ";" or backslash`);
		const segments = p.split("/").slice(1);
		const last = segments.length - 1;
		if (p !== "/" && segments[last] === "") segments.pop();
		segments.forEach((seg, i) => {
			if (seg === "" && p !== "/") fail(`path "${p}" has an empty segment`);
			if (seg === "." || seg === "..") fail(`path "${p}" must not contain dot segments`);
			if (seg === "**" && i !== segments.length - 1) fail(`path "${p}": "**" is only allowed as the last segment`);
			if (seg.includes("*") && seg !== "*" && seg !== "**") fail(`path "${p}": "*" stands for one whole segment and "**" for the rest; partial wildcards are not supported`);
		});
		if (segments.length === 1 && segments[0] === "**") return undefined; // "/**" covers every path
		out.push(p === "/" ? "/" : `/${segments.join("/")}`);
	}
	return out.length ? [...new Set(out)] : undefined;
}

// ── network decisions ───────────────────────────────────────────

export function hostMatches(pattern: string, host: string): boolean {
	if (pattern === "*") return true;
	if (isLoopbackHost(pattern) && isLoopbackHost(host)) return true;
	if (pattern.startsWith("*.")) return host.endsWith(pattern.slice(1)) && host.length > pattern.length - 1;
	return pattern === host;
}

export function portMatches(spec: string | undefined, port: number | undefined): boolean {
	if (!spec) return true;
	if (port === undefined) return false;
	return parsePorts(spec).some((r) => port >= r.from && port <= r.to);
}

function cidrMatches(cidr: string, host: string, addresses: string[] | undefined, effect: PolicyEffect): boolean {
	const { list } = parseCidr(cidr);
	const inRange = (a: string) => {
		const family = isIP(a);
		return family === 4 ? list.check(a, "ipv4") : family === 6 ? list.check(a, "ipv6") : false;
	};
	if (isIP(host)) return inRange(host);
	if (!addresses?.length) return false;
	// A name falls in a denied range when any address does, and in an allowed range only when all do.
	return effect === "deny" ? addresses.some(inRange) : addresses.every(inRange);
}

/**
 * Active network rules that name the host, whatever their effect and ports. Rules for every host
 * ("*") name none. A cidr rule names a host when any of its addresses is in the range.
 */
export function rulesNaming(policy: Policy | undefined, host: string, addresses?: string[]): PolicyRule[] {
	const h = canonicalHost(host);
	return networkRules(policy).filter((r) => (r.host !== undefined ? r.host !== "*" && hostMatches(r.host, h) : cidrMatches(r.cidr!, h, addresses, "deny")));
}

export function needsAddresses(policy: Policy | undefined, host: string): boolean {
	return !!policy && !isIP(canonicalHost(host)) && networkRules(policy).some((r) => r.cidr);
}

function describeNet(rule: PolicyRule): string {
	return `${rule.host ?? rule.cidr}${rule.ports ? `:${rule.ports}` : ""}`;
}

export function describeRule(rule: PolicyRule): string {
	if (rule.action === "browser.use") return "workers may use a headless browser";
	if (rule.action === "ghidra.use") return "workers may analyze binaries with Ghidra";
	if (rule.action !== "http.request") return describeNet(rule);
	return `${rule.methods?.join(",") ?? "*"} ${describeNet(rule)}${rule.paths ? ` ${rule.paths.join(" ")}` : ""}`;
}

function destinationMatches(rule: PolicyRule, host: string, port: number | undefined, addresses: string[] | undefined): boolean {
	return portMatches(rule.ports, port) && (rule.host !== undefined ? hostMatches(rule.host, host) : cidrMatches(rule.cidr!, host, addresses, rule.effect));
}

/**
 * Decide an outbound connection by host and port. `addresses` are the host's resolved addresses
 * (only consulted by cidr rules); a name that could not be resolved never matches a cidr rule.
 *
 * `httpRuled` is set when an active http.request rule covers the destination: the final decision
 * then depends on each request (decideHttp), and the connection may only carry HTTP the sandbox
 * proxy can read. `allowed` then means "some request to it could be allowed".
 */
export function decideNet(policy: Policy | undefined, request: { host: string; port?: number }, addresses?: string[]): Decision & { httpRuled?: boolean } {
	const host = canonicalHost(request.host);
	const target = `${host}${request.port ? `:${request.port}` : ""}`;
	if (!policy) return { allowed: false, reason: `${target}: no approved policy yet (all connections are denied until the user approves one)` };
	const matching = networkRules(policy).filter((r) => destinationMatches(r, host, request.port, addresses));
	const net = matching.filter((r) => r.action === "net.connect");
	const deny = net.find((r) => r.effect === "deny");
	if (deny) return { allowed: false, ruleId: deny.id, reason: `${target} is denied by ${deny.id} (deny ${describeNet(deny)})` };
	const http = matching.filter((r) => r.action === "http.request");
	const allow = net.find((r) => r.effect === "allow");
	if (http.length) {
		const httpAllow = http.find((r) => r.effect === "allow");
		if (!allow && !httpAllow) return { allowed: false, httpRuled: true, reason: `${target} is not covered by any allow rule (default deny)` };
		return { allowed: true, httpRuled: true, ruleId: (allow ?? httpAllow)!.id, reason: `${target}: requests are decided one by one (HTTP rules ${http.map((r) => r.id).join(", ")})` };
	}
	if (allow) return { allowed: true, ruleId: allow.id, reason: `${target} is allowed by ${allow.id}` };
	return { allowed: false, reason: `${target} is not covered by any allow rule (default deny)` };
}

// ── tunnels in inspection mode ──────────────────────────────────

/** True when a client's first bytes open an SSH connection (RFC 4253 identification string). */
export function looksLikeSsh(head: Uint8Array): boolean {
	const text = Buffer.from(head.subarray(0, 4)).toString("latin1");
	return text.length >= 3 && "SSH-".startsWith(text);
}

/**
 * Decide a tunnel the inspecting proxy cannot read (docs/DESIGN.md §28.5). In inspection mode such
 * a tunnel could carry HTTP past the rules (a host without HTTP rules served by the same server as
 * one with them), so only SSH passes, and only to destinations that no http.request rule covers.
 */
export function decideTunnel(policy: Policy | undefined, request: { host: string; port: number }, head: Uint8Array, addresses?: string[]): Decision {
	const host = canonicalHost(request.host);
	const target = `${host}:${request.port}`;
	const d = decideNet(policy, request, addresses);
	if (!d.allowed) return d;
	if (!looksLikeSsh(head))
		return {
			allowed: false,
			reason: `${target}: HTTP inspection is on for this run (it has http.request rules), and in that mode the sandbox proxy lets through only HTTP, HTTPS, and SSH; this connection carried another protocol. A net.connect rule does not change this`,
		};
	const http = networkRules(policy).filter((r) => r.action === "http.request" && destinationMatches(r, host, request.port, addresses));
	if (http.length)
		return {
			allowed: false,
			ruleId: http[0]!.id,
			reason: `${target}: SSH cannot reach this destination because the http.request rule${http.length > 1 ? "s" : ""} ${http.map((r) => r.id).join(", ")} cover${http.length > 1 ? "" : "s"} it, and their limits can only be applied to HTTP. A net.connect rule does not change this; only the user can decide to drop those limits`,
		};
	return { allowed: true, ...(d.ruleId ? { ruleId: d.ruleId } : {}), reason: `${target}: SSH allowed by ${d.ruleId} (no http.request rule covers it)` };
}

/**
 * Allow net.connect rules that open SSH (port 22, or every port) to a host an http.request rule also
 * covers: in inspection mode SSH cannot reach it (decideTunnel). One line per such rule, for the
 * approval dialog. Names only; cidr rules are not compared.
 */
export function sshBlockedByHttpRules(policy: Policy): string[] {
	if (!needsInspection(policy)) return [];
	const rules = networkRules(policy);
	const http = rules.filter((r) => r.action === "http.request" && r.host !== undefined && portMatches(r.ports, 22));
	const out: string[] = [];
	for (const r of rules) {
		if (r.action !== "net.connect" || r.effect !== "allow" || r.host === undefined || r.host === "*" || !portMatches(r.ports, 22)) continue;
		const covering = http.filter((h) => hostMatches(h.host!, r.host!));
		if (covering.length)
			out.push(`${r.id} allows port 22 of ${r.host}, but the http.request rule${covering.length > 1 ? "s" : ""} ${covering.map((h) => h.id).join(", ")} also cover${covering.length > 1 ? "" : "s"} it: with HTTP inspection on, SSH to it is refused.`);
	}
	return out;
}

// ── HTTP request decisions ──────────────────────────────────────

function decodeOnce(path: string): string | undefined {
	if (/%(?![0-9a-fA-F]{2})/.test(path)) return undefined;
	try {
		return decodeURIComponent(path);
	} catch {
		return undefined;
	}
}

/** One way a server may read a path: backslashes as slashes, ";params" dropped, empty and dot segments resolved. */
function shapePath(path: string, resolveDots: boolean): string | undefined {
	if (path.includes("\0")) return undefined;
	const out: string[] = [];
	for (const raw of path.replace(/\\/g, "/").split("/")) {
		const seg = raw.split(";")[0]!;
		if (seg === "" || (resolveDots && seg === ".")) continue;
		if (resolveDots && seg === "..") out.pop();
		else out.push(seg);
	}
	return `/${out.join("/")}`;
}

/**
 * The ways servers may read a request path: as spelled, percent-decoded (repeatedly, for double
 * encoding), each with and without dot segments resolved. `unreadable` is set when a reading cannot
 * be made (malformed escapes, NUL, or encoding nested deeper than three levels).
 */
export function pathReadings(requestTarget: string): { readings: string[]; unreadable: boolean } {
	const path = requestTarget.split("?")[0]!.split("#")[0]!;
	const set = new Set<string>();
	let unreadable = false;
	let cur = path;
	for (let i = 0; i < 4; i++) {
		const resolved = shapePath(cur, true);
		const literal = shapePath(cur, false);
		if (resolved === undefined || literal === undefined) {
			unreadable = true;
			break;
		}
		set.add(resolved);
		set.add(literal);
		const next = decodeOnce(cur);
		if (next === undefined) {
			unreadable = true;
			break;
		}
		if (next === cur) break;
		if (i === 3) unreadable = true;
		cur = next;
	}
	return { readings: [...set], unreadable };
}

function patternMatches(pattern: string, reading: string, ignoreCase: boolean): boolean {
	const norm = (x: string) => (ignoreCase ? x.toLowerCase() : x);
	const ps = pattern.split("/").filter(Boolean);
	const rs = reading.split("/").filter(Boolean);
	const deep = ps[ps.length - 1] === "**";
	if (deep) ps.pop();
	if (deep ? rs.length < ps.length : rs.length !== ps.length) return false;
	return ps.every((seg, i) => seg === "*" || norm(seg) === norm(rs[i]!));
}

/** A deny rule matches when any reading matches (case-insensitively); an allow rule only when all do. */
function pathsMatch(rule: PolicyRule, path: { readings: string[]; unreadable: boolean }): boolean {
	if (!rule.paths) return true;
	const hit = (reading: string) => rule.paths!.some((p) => patternMatches(p, reading, rule.effect === "deny"));
	if (rule.effect === "deny") return path.unreadable || path.readings.some(hit);
	return !path.unreadable && path.readings.every(hit);
}

/** Same asymmetry for methods: `methods` holds the request method and any method-override header values. */
function methodsMatch(rule: PolicyRule, methods: string[]): boolean {
	if (!rule.methods) return true;
	if (rule.effect === "deny") return methods.some((m) => rule.methods!.includes(m.toUpperCase()));
	return methods.every((m) => rule.methods!.includes(m));
}

export interface HttpRequestInfo {
	host: string;
	port?: number;
	method: string;
	/** Request target as the client spelled it (path and query). */
	target: string;
	/** Host named by the Host header, when it differs from the connection target. */
	headerHost?: string;
	/** Methods named by X-HTTP-Method-Override style headers. */
	overrideMethods?: string[];
}

/** Short description of a request for messages and records (no query string). */
export function describeRequest(request: HttpRequestInfo): string {
	const path = request.target.split("?")[0]!.split("#")[0] || "/";
	return `${request.method} ${canonicalHost(request.host)}${request.port ? `:${request.port}` : ""}${path.length > 160 ? `${path.slice(0, 160)}…` : path}`;
}

/**
 * Decide one HTTP request: a matching deny (net.connect on the destination, or http.request on the
 * request) denies; otherwise a matching allow of either kind allows; otherwise it is denied. Deny
 * rules are also applied to the host named by a differing Host header.
 */
export function decideHttp(policy: Policy | undefined, request: HttpRequestInfo, addresses?: string[]): Decision {
	const host = canonicalHost(request.host);
	const what = describeRequest(request);
	if (!policy) return { allowed: false, reason: `${what}: no approved policy yet (all connections are denied until the user approves one)` };
	const path = pathReadings(request.target);
	const methods = [request.method, ...(request.overrideMethods ?? [])];
	const requestMatches = (r: PolicyRule) => r.action === "net.connect" || (methodsMatch(r, methods) && pathsMatch(r, path));
	const rules = networkRules(policy);
	const matching = rules.filter((r) => destinationMatches(r, host, request.port, addresses) && requestMatches(r));
	const deny = matching.find((r) => r.effect === "deny");
	if (deny) return { allowed: false, ruleId: deny.id, reason: `${what} is denied by ${deny.id} (deny ${describeRule(deny)})` };
	const other = request.headerHost ? canonicalHost(request.headerHost) : undefined;
	if (other && other !== host) {
		const viaHeader = rules.find((r) => r.effect === "deny" && destinationMatches(r, other, request.port, undefined) && requestMatches(r));
		if (viaHeader) return { allowed: false, ruleId: viaHeader.id, reason: `${what} with Host header ${other} is denied by ${viaHeader.id} (deny ${describeRule(viaHeader)})` };
	}
	const allow = matching.find((r) => r.effect === "allow");
	if (allow) return { allowed: true, ruleId: allow.id, reason: `${what} is allowed by ${allow.id}` };
	return { allowed: false, reason: `${what} is not covered by any allow rule (default deny)` };
}

// ── record files ────────────────────────────────────────────────

/**
 * Absolute, symlink-resolved form of a path whose tail may not exist yet. Dangling symlinks are
 * followed too, so a link cannot be used to reach a record file under another name.
 */
export function resolvePath(path: string, cwd: string, depth = 0): string {
	const raw = path.replace(/^@/, "");
	const expanded = raw === "~" ? homedir() : raw.startsWith("~/") ? join(homedir(), raw.slice(2)) : raw;
	const abs = resolve(cwd, expanded);
	let head = abs;
	const tail: string[] = [];
	for (;;) {
		try {
			return join(realpathSync(head), ...tail.reverse());
		} catch {
			try {
				if (depth < 16 && lstatSync(head).isSymbolicLink()) {
					const target = resolve(dirname(head), readlinkSync(head));
					return join(resolvePath(target, cwd, depth + 1), ...tail.reverse());
				}
			} catch {
				// not present: keep walking up
			}
			const parent = dirname(head);
			if (parent === head) return abs;
			tail.push(head.slice(parent.length).replace(/^\//, ""));
			head = parent;
		}
	}
}

export function within(dir: string, target: string): boolean {
	const rel = relative(dir, target);
	return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * The review's record files (database and WAL) are never written by model-driven tools. Returns the
 * refusal reason when `path` is one of them. This is record integrity, not a rule of engagement.
 */
export function recordWriteRefusal(path: string, cwd: string, recordFiles: string[]): string | undefined {
	const target = resolvePath(path, cwd);
	return recordFiles.some((p) => within(resolvePath(p, cwd), target)) ? `${target} is a opencode-security record file and cannot be written` : undefined;
}

/** Sandbox filesystem configuration: everything readable and writable except the record files. */
export function sandboxFilesystem(cwd: string, recordFiles: string[]): { denyRead: string[]; allowWrite: string[]; denyWrite: string[] } {
	return { denyRead: [], allowWrite: ["/"], denyWrite: recordFiles.map((p) => resolvePath(p, cwd)) };
}

/**
 * A deny rule that matches every connection (or every request). Since a matching deny wins over every
 * allow, it blocks the allowed targets too, and what no rule allows is denied anyway.
 */
export function isCatchAllDeny(rule: PolicyRuleInput): boolean {
	if (rule.effect !== "deny" || rule.disabled || rule.ports || TOOL_ACTIONS.includes(rule.action)) return false;
	const everywhere = rule.host === "*" || rule.cidr === "0.0.0.0/0" || rule.cidr === "::/0";
	return everywhere && (rule.action === "net.connect" || (!rule.methods?.length && !rule.paths?.length));
}

// ── rendering ───────────────────────────────────────────────────

export function ruleLine(rule: PolicyRule): string {
	return `${rule.id} ${rule.effect.padEnd(5)} ${rule.action} ${describeRule(rule)}${rule.note ? `  (${rule.note})` : ""}${rule.disabled ? "  [OFF]" : ""}`;
}

/** What request inspection means for the run; shown wherever a policy with HTTP rules is approved. */
export const INSPECTION_NOTES = [
	"HTTP inspection is ON for this run because the policy has http.request rules. For every host, not only those with HTTP rules:",
	"  - only HTTP, HTTPS, and SSH pass: SSH only to destinations without http.request rules; other protocols (database clients, raw tunnels) are refused",
	"  - HTTPS is decrypted by the sandbox proxy to read method and path; servers with certificates this machine does not trust fail (setting: targetCaCerts)",
	"  - WebSocket, gRPC and other HTTP/2-only clients, certificate-pinning clients, client certificates, Java clients, and the TRACE method do not work",
	"  - query strings, headers and bodies are not checked",
];

/** What allowing the browser means; shown wherever a policy with browser.use is approved (docs/DESIGN.md §26.6). */
export const BROWSER_NOTES = [
	"BROWSER is allowed for workers (browser.use):",
	"  - workers drive a headless Chromium; the target's JavaScript runs on this machine inside the sandbox, with Chromium's own sandbox off",
	"  - the browser's connections follow the rules above; third-party hosts the rules do not allow (CDNs, fonts, analytics) are refused, so pages may look different",
	"  - the browser can write only to its own directories" + (process.platform === "linux" ? "; on Linux its processes may use this machine's local Unix sockets (run-code is refused there)" : ""),
];

/** What allowing Ghidra means; shown wherever a policy with ghidra.use is approved (docs/DESIGN.md §8). */
export const GHIDRA_NOTES = [
	"GHIDRA is allowed for workers (ghidra.use):",
	"  - workers analyze binaries through the GhidraMCP server already running on this machine; that server runs OUTSIDE the sandbox, with your permissions",
	"  - workers reach it only through opencode-security's tools: reading, and renaming, commenting and typing; scripts, project and server management, and deleting are refused",
	"  - binaries are copied to .opencode-security/ghidra/ and imported into the folder /opencode-security of the server's open project; workers cannot open other programs of that project, and the target's directory is not changed",
];

/** Human-readable policy, used for the approval dialog, prompts, and the report. */
export function renderPolicy(policy: Policy): string {
	const lines = ["Rules (any matching deny wins, then any matching allow, then the default):"];
	if (!policy.rules.length) lines.push("  (none)");
	for (const r of policy.rules) lines.push(`  ${ruleLine(r)}`);
	if (policy.rules.some((r) => r.disabled)) lines.push("Rules marked [OFF] were switched off by the user and are not applied.");
	lines.push("Default: deny every connection and request no rule allows. Local file access is not restricted.", "Enforced on: bash commands of the planner and workers (sandbox).");
	if (needsInspection(policy)) lines.push(...INSPECTION_NOTES);
	if (browserAllowed(policy)) lines.push(...BROWSER_NOTES);
	if (ghidraAllowed(policy)) lines.push(...GHIDRA_NOTES);
	if (policy.advisories.length) {
		lines.push("Advisories (given to the model as instructions, NOT enforced):");
		for (const a of policy.advisories) lines.push(`  - ${a}${policy.advisories_off.includes(a) ? "  [OFF]" : ""}`);
	}
	return lines.join("\n");
}

/** Lines added and removed between two policy versions (by rule text, ignoring ids). */
export function diffPolicy(previous: Policy | undefined, next: Policy): { added: string[]; removed: string[] } {
	const key = (r: PolicyRule) => ruleLine({ ...r, id: "" }).trim();
	const before = new Set((previous?.rules ?? []).map(key));
	const after = new Set(next.rules.map(key));
	const adv = (p: Policy | undefined) => new Set((p?.advisories ?? []).map((a) => `advisory: ${a}${p!.advisories_off.includes(a) ? "  [OFF]" : ""}`));
	const advBefore = adv(previous);
	const advAfter = adv(next);
	return {
		added: [...[...after].filter((k) => !before.has(k)), ...[...advAfter].filter((k) => !advBefore.has(k))],
		removed: [...[...before].filter((k) => !after.has(k)), ...[...advBefore].filter((k) => !advAfter.has(k))],
	};
}
