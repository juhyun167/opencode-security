// Applies the run's approved policy for one actor (the planner session or one worker): judges sandbox
// connections and records refusals. It also keeps the review's record files out of reach of tools.
import { lookup } from "node:dns/promises";
import type { Db } from "../core/db.ts";
import { getPolicy, type PolicyVersion, recordBlock } from "../core/policy-store.ts";
import type { NetJudge, RequestJudge, SandboxFs, TunnelJudge } from "../sandbox/runtime.ts";
import { existsSync } from "node:fs";
import { webUiRefusal } from "../web/guard.ts";
import { webKeyPath, webRecordPath } from "../web/instance.ts";
import { browserAllowed, canonicalHost, ghidraAllowed, type Decision, decideHttp, decideNet, decideTunnel, describeRequest, type HttpRequestInfo, needsAddresses, needsInspection, recordWriteRefusal, sandboxFilesystem } from "./policy.ts";

/** Distinct refused request targets recorded per actor before further ones are summed up in one row. */
export const MAX_HTTP_BLOCK_TARGETS = 200;

export interface EnforcerOptions {
	db: () => Db | undefined;
	runId: () => number | undefined;
	actor: "planner" | "worker";
	intentId?: number;
	cwd: string;
	/** Never-writable paths (the review database and its WAL files). */
	protectedPaths: string[];
	/**
	 * Whether this actor's sandbox currently reads HTTP requests (inspection mode). While it does
	 * not, destinations with HTTP rules are refused outright: their rules could not be applied.
	 */
	inspecting?: () => boolean;
	/** Name resolution for cidr rules; defaults to the system resolver with a short timeout. */
	resolve?: (host: string) => Promise<string[] | undefined>;
	/** Called after a refusal was recorded (first occurrence and repeats). */
	onBlock?: (info: { action: string; target: string; first: boolean; count: number }) => void;
}

const WRITE_TOOLS = new Set(["write", "edit"]);

/** The path a file tool call (write, edit) writes, or undefined for other tools. */
export function toolWritePath(toolName: string, input: unknown): string | undefined {
	if (!WRITE_TOOLS.has(toolName)) return undefined;
	const raw = (input as { path?: unknown } | undefined)?.path;
	return typeof raw === "string" && raw.trim() ? raw.trim() : undefined;
}

async function systemResolve(host: string): Promise<string[] | undefined> {
	try {
		const result = await Promise.race([
			lookup(host, { all: true, verbatim: true }),
			new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), 3000)),
		]);
		return result.map((r) => r.address);
	} catch {
		return undefined;
	}
}

export class PolicyEnforcer {
	private cached: { version: number; value: PolicyVersion } | undefined;
	private readonly opts: EnforcerOptions;

	constructor(opts: EnforcerOptions) {
		this.opts = opts;
	}

	/** The policy in force for the current run (re-read when a new version is approved). */
	current(): PolicyVersion | undefined {
		const db = this.opts.db();
		const runId = this.opts.runId();
		if (!db || !runId) return undefined;
		try {
			const row = db.prepare("SELECT COALESCE(MAX(version), 0) v FROM run_policies WHERE run_id = ?").get(runId) as { v: number };
			if (!row.v) return undefined;
			if (this.cached?.version !== row.v) this.cached = { version: row.v, value: getPolicy(db, runId)! };
			return this.cached.value;
		} catch {
			return this.cached?.value;
		}
	}

	/** True when the policy in force lets workers use the browser (docs/DESIGN.md §26.6). */
	browserAllowed(): boolean {
		return browserAllowed(this.current()?.policy);
	}

	/** Record a browser command refused because the policy does not allow the browser. */
	recordBrowserRefusal(): string {
		const pv = this.current();
		const reason = pv ? `the browser is not allowed by policy v${pv.version} (no active allow browser.use rule)` : "no approved policy yet";
		this.record("browser.use", "browser", { allowed: false, reason }, pv?.version);
		return reason;
	}

	/** True when the policy in force lets workers use Ghidra (docs/DESIGN.md §8). */
	ghidraAllowed(): boolean {
		return ghidraAllowed(this.current()?.policy);
	}

	/** Record a Ghidra call refused because the policy does not allow Ghidra. */
	recordGhidraRefusal(): string {
		const pv = this.current();
		const reason = pv ? `Ghidra is not allowed by policy v${pv.version} (no active allow ghidra.use rule)` : "no approved policy yet";
		this.record("ghidra.use", "ghidra", { allowed: false, reason }, pv?.version);
		return reason;
	}

	/** True when the policy in force has HTTP rules, so this actor's sandbox must inspect requests. */
	wantsInspection(): boolean {
		return needsInspection(this.current()?.policy);
	}

	private addresses(pv: PolicyVersion | undefined, host: string): Promise<string[] | undefined> | undefined {
		return needsAddresses(pv?.policy, host) ? (this.opts.resolve ?? systemResolve)(canonicalHost(host)) : undefined;
	}

	readonly judge: NetJudge = async (host, port, context) => {
		const pv = this.current();
		const target = `${canonicalHost(host)}${port !== undefined ? `:${port}` : ""}`;
		const web = await this.webUi(host, port);
		if (web) {
			this.record("net.connect", target, web, pv?.version);
			return { allowed: false, reason: web.reason };
		}
		let d: Decision = decideNet(pv?.policy, { host, ...(port !== undefined ? { port } : {}) }, await this.addresses(pv, host));
		let needsInspectionFirst = false;
		if (d.allowed && (d as { httpRuled?: boolean }).httpRuled) {
			// Allowed requests are decided one by one in judgeRequest; without inspection none can be.
			if (this.opts.inspecting?.()) return { allowed: true, reason: d.reason };
			needsInspectionFirst = true;
			d = { allowed: false, reason: `${target} has HTTP rules, which need request inspection; the sandbox switches to it before the next command (retry the command)` };
		}
		// An observed process (the user's login window) passes where only the default denies; deny rules hold.
		// Where HTTP rules touch the destination, its deny rules are applied request by request, which needs inspection.
		if (!d.allowed && context?.observe && pv && !d.ruleId && !needsInspectionFirst && (!(d as { httpRuled?: boolean }).httpRuled || this.opts.inspecting?.()))
			return { allowed: true, observed: true, reason: `${target} is not covered by any rule; let through and recorded for the user's login` };
		if (!d.allowed) this.record("net.connect", target, d, pv?.version);
		return { allowed: d.allowed, reason: d.reason };
	};

	/** Decide one HTTP request seen by the inspecting sandbox proxy; refusals are recorded. */
	readonly judgeRequest: RequestJudge = async (request: HttpRequestInfo, context) => {
		const pv = this.current();
		const web = await this.webUi(request.host, request.port ?? 80);
		if (web) {
			this.record("http.request", this.requestTarget(request), web, pv?.version);
			return { allowed: false, reason: web.reason };
		}
		const d = decideHttp(pv?.policy, request, await this.addresses(pv, request.host));
		if (!d.allowed && context?.observe && pv && !d.ruleId) return { allowed: true, observed: true, reason: `${describeRequest(request)} is not covered by any rule; let through and recorded for the user's login` };
		if (!d.allowed) this.record("http.request", this.requestTarget(request), d, pv?.version);
		return { allowed: d.allowed, reason: d.reason };
	};

	/**
	 * Decide a tunnel the inspecting proxy cannot read, by its first bytes (docs/DESIGN.md §28.5).
	 * Refusals are recorded like other connections.
	 */
	readonly judgeTunnel: TunnelJudge = async (host, port, head) => {
		const pv = this.current();
		const web = await this.webUi(host, port);
		if (web) {
			this.record("net.connect", `${canonicalHost(host)}:${port}`, web, pv?.version);
			return { allowed: false, reason: web.reason };
		}
		const d = decideTunnel(pv?.policy, { host, port }, head, await this.addresses(pv, host));
		if (!d.allowed) this.record("net.connect", `${canonicalHost(host)}:${port}`, d, pv?.version);
		return { allowed: d.allowed, reason: d.reason };
	};

	/** The web UI of this directory, refused whatever the rules say (docs/web-ui/ARCHITECTURE.md §5.6). */
	private async webUi(host: string, port: number | undefined): Promise<Decision | undefined> {
		const reason = await webUiRefusal(this.opts.cwd, host, port, this.opts.resolve);
		return reason ? { allowed: false, reason } : undefined;
	}

	/** Record key for a refused request; past the cap, further paths share one row per method and host. */
	private requestTarget(request: HttpRequestInfo): string {
		const target = describeRequest(request);
		const db = this.opts.db();
		const runId = this.opts.runId();
		if (!db || !runId) return target;
		try {
			const args = [runId, this.opts.intentId ?? 0, this.opts.actor];
			const known = db.prepare("SELECT 1 FROM policy_blocks WHERE run_id = ? AND intent_id = ? AND actor = ? AND action = 'http.request' AND target = ?").get(...args, target);
			if (known) return target;
			const row = db.prepare("SELECT COUNT(*) c FROM policy_blocks WHERE run_id = ? AND intent_id = ? AND actor = ? AND action = 'http.request'").get(...args) as { c: number };
			if (row.c < MAX_HTTP_BLOCK_TARGETS) return target;
		} catch {
			return target;
		}
		return `${request.method} ${canonicalHost(request.host)}${request.port ? `:${request.port}` : ""} (other paths)`;
	}

	/** Refusal reason when a file tool would write a record file. */
	checkRecordWrite(path: string): string | undefined {
		return recordWriteRefusal(path, this.opts.cwd, [...this.opts.protectedPaths, webRecordPath(this.opts.cwd)]);
	}

	/**
	 * Sandbox file configuration: unrestricted except for the record files, and the web UI's record
	 * while it exists: the port in it is what the sandbox refuses (docs/web-ui/ARCHITECTURE.md §5.6).
	 * An absent path is left out, since on Linux the sandbox would place a stand-in file there.
	 */
	sandboxFs(): SandboxFs {
		const web = webRecordPath(this.opts.cwd);
		// The web UI's access key is protected the same way: a command must not replace it.
		const key = webKeyPath(this.opts.cwd);
		return sandboxFilesystem(this.opts.cwd, [...this.opts.protectedPaths, ...(existsSync(web) ? [web] : []), ...(existsSync(key) ? [key] : [])]);
	}

	/** Record a sandbox failure for this actor (the command was refused). */
	recordSandboxFailure(reason: string): void {
		this.record("sandbox", "sandbox", { allowed: false, reason }, this.current()?.version);
	}

	private record(action: "net.connect" | "http.request" | "browser.use" | "ghidra.use" | "sandbox", target: string, d: Decision, version: number | undefined): void {
		const db = this.opts.db();
		const runId = this.opts.runId();
		if (!db || !runId) return;
		try {
			const r = recordBlock(db, {
				runId,
				...(this.opts.intentId ? { intentId: this.opts.intentId } : {}),
				actor: this.opts.actor,
				action,
				target,
				...(d.ruleId ? { ruleId: d.ruleId } : {}),
				...(version ? { policyVersion: version } : {}),
				reason: d.reason,
			});
			this.opts.onBlock?.({ action, target, first: r.first, count: r.count });
		} catch {
			// recording must never turn a refusal into an allow; the decision already stands
		}
	}
}
