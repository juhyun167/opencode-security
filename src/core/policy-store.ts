// Persistence for rules of engagement: approved policy versions, sandbox enforcement state, and
// refused accesses. See docs/DESIGN.md §15.
import { type Policy, type PolicyAction, storedPolicy } from "../policy/policy.ts";
import { type Db, nowIso, parseJson, transaction } from "./db.ts";
import { labelOf } from "./refs.ts";
import { addEvent } from "./store.ts";

export interface PolicyVersion {
	version: number;
	policy: Policy;
	reason: string;
	approval: { method: string; at: string; digest: string; answer?: string };
	approved_at: string;
}

export interface Enforcement {
	sandbox: "enforced" | "disabled";
	reason?: string;
	decided_at: string;
	upstream?: string;
}

export interface PolicyBlock {
	id: number;
	intent_id: number;
	actor: "planner" | "worker";
	action: PolicyAction | "sandbox";
	target: string;
	rule_id: string | null;
	policy_version: number | null;
	reason: string;
	first_at: string;
	last_at: string;
	count: number;
}

function rowToVersion(row: Record<string, unknown>): PolicyVersion {
	return {
		version: Number(row.version),
		policy: storedPolicy(parseJson(row.policy as string, { rules: [] })),
		reason: String(row.reason),
		approval: parseJson(row.approval as string, { method: "unknown", at: "", digest: "" }),
		approved_at: String(row.approved_at),
	};
}

/** Store a user-approved policy as the next version for the run. */
export function savePolicy(db: Db, runId: number, policy: Policy, reason: string, approval: PolicyVersion["approval"]): number {
	return transaction(db, () => {
		const row = db.prepare("SELECT COALESCE(MAX(version), 0) v FROM run_policies WHERE run_id = ?").get(runId) as { v: number };
		const version = row.v + 1;
		db.prepare("INSERT INTO run_policies(run_id, version, policy, reason, approval, approved_at) VALUES (?,?,?,?,?,?)").run(
			runId,
			version,
			JSON.stringify(policy),
			reason,
			JSON.stringify(approval),
			approval.at || nowIso(),
		);
		const auto = approval.method === "auto" || approval.method === "request:auto";
		addEvent(db, runId, "policy_approved", auto ? "auto" : "user", `policy v${version} approved${auto ? " by auto mode" : ""}: ${policy.rules.length} rule(s), ${policy.advisories.length} advisory(ies)`);
		return version;
	});
}

/** The policy in force: the newest approved version. */
export function getPolicy(db: Db, runId: number): PolicyVersion | undefined {
	const row = db.prepare("SELECT * FROM run_policies WHERE run_id = ? ORDER BY version DESC LIMIT 1").get(runId) as Record<string, unknown> | undefined;
	return row ? rowToVersion(row) : undefined;
}

export function listPolicies(db: Db, runId: number): PolicyVersion[] {
	return (db.prepare("SELECT * FROM run_policies WHERE run_id = ? ORDER BY version").all(runId) as Record<string, unknown>[]).map(rowToVersion);
}

export function setEnforcement(db: Db, runId: number, e: Omit<Enforcement, "decided_at">): void {
	db.prepare(
		`INSERT INTO run_enforcement(run_id, sandbox, reason, decided_at, upstream) VALUES (?,?,?,?,?)
     ON CONFLICT(run_id) DO UPDATE SET sandbox = excluded.sandbox, reason = excluded.reason, decided_at = excluded.decided_at, upstream = excluded.upstream`,
	).run(runId, e.sandbox, e.reason ?? null, nowIso(), e.upstream ?? null);
	addEvent(
		db,
		runId,
		e.sandbox === "enforced" ? "sandbox_enforced" : "sandbox_disabled",
		e.sandbox === "enforced" ? "system" : "user",
		e.sandbox === "enforced" ? "bash commands run in the sandbox" : `user chose to run WITHOUT the sandbox: ${e.reason ?? "unknown reason"}`,
	);
}

export function getEnforcement(db: Db, runId: number): Enforcement | undefined {
	const row = db.prepare("SELECT * FROM run_enforcement WHERE run_id = ?").get(runId) as Record<string, unknown> | undefined;
	if (!row) return undefined;
	return {
		sandbox: row.sandbox as Enforcement["sandbox"],
		...(row.reason ? { reason: String(row.reason) } : {}),
		decided_at: String(row.decided_at),
		...(row.upstream ? { upstream: String(row.upstream) } : {}),
	};
}

export interface BlockInput {
	runId: number;
	intentId?: number;
	actor: "planner" | "worker";
	action: PolicyAction | "sandbox";
	target: string;
	ruleId?: string;
	policyVersion?: number;
	reason: string;
}

/**
 * Record a refused access. Repeats of the same target by the same actor update one row; the event
 * log gets an entry only for the first occurrence, so a scanning loop cannot flood it.
 */
export function recordBlock(db: Db, b: BlockInput): { id: number; first: boolean; count: number } {
	return transaction(db, () => {
		const now = nowIso();
		const intentId = b.intentId ?? 0;
		const existing = db
			.prepare("SELECT id, count FROM policy_blocks WHERE run_id = ? AND intent_id = ? AND actor = ? AND action = ? AND target = ?")
			.get(b.runId, intentId, b.actor, b.action, b.target) as { id: number; count: number } | undefined;
		if (existing) {
			db.prepare("UPDATE policy_blocks SET count = count + 1, last_at = ?, reason = ?, rule_id = ?, policy_version = ? WHERE id = ?").run(
				now,
				b.reason,
				b.ruleId ?? null,
				b.policyVersion ?? null,
				existing.id,
			);
			return { id: existing.id, first: false, count: existing.count + 1 };
		}
		const r = db
			.prepare(
				"INSERT INTO policy_blocks(run_id, intent_id, actor, action, target, rule_id, policy_version, reason, first_at, last_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
			)
			.run(b.runId, intentId, b.actor, b.action, b.target, b.ruleId ?? null, b.policyVersion ?? null, b.reason, now, now);
		const who = b.actor === "planner" ? "planner" : labelOf(db, intentId);
		addEvent(db, b.runId, b.action === "sandbox" ? "sandbox_failure" : "policy_block", "system", `${who}: ${b.action} ${b.target} refused (${b.reason})`, intentId || null);
		return { id: Number(r.lastInsertRowid), first: true, count: 1 };
	});
}

export function listBlocks(db: Db, runId: number, opts: { afterId?: number; intentId?: number; limit?: number } = {}): PolicyBlock[] {
	const where = ["run_id = ?"];
	const args: Array<number> = [runId];
	if (opts.afterId !== undefined) {
		where.push("id > ?");
		args.push(opts.afterId);
	}
	if (opts.intentId !== undefined) {
		where.push("intent_id = ?");
		args.push(opts.intentId);
	}
	const limit = opts.limit ?? 1000;
	return db.prepare(`SELECT * FROM policy_blocks WHERE ${where.join(" AND ")} ORDER BY id LIMIT ${Math.max(1, Math.floor(limit))}`).all(...args) as unknown as PolicyBlock[];
}

/** Last id and total refusal count of a run, for change detection. */
export function blockCursor(db: Db, runId: number): { maxId: number; total: number } {
	const row = db.prepare("SELECT COALESCE(MAX(id), 0) m, COALESCE(SUM(count), 0) t FROM policy_blocks WHERE run_id = ?").get(runId) as { m: number; t: number };
	return { maxId: row.m, total: row.t };
}
