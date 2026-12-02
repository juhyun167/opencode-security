import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Db, openDb } from "../src/core/db.ts";
import { getPolicy, savePolicy } from "../src/core/policy-store.ts";
import { addIntents, claimNextQueued, createRun, defineRun, queueIntents, setPendingConfirmation } from "../src/core/store.ts";
import { type PolicyRuleInput, validatePolicy } from "../src/policy/policy.ts";

export function tempDir(): { dir: string; cleanup: () => void } {
	const dir = mkdtempSync(join(tmpdir(), "ocsec-test-"));
	return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

export function tempDb(): { db: Db; dir: string; path: string; cleanup: () => void } {
	const { dir, cleanup } = tempDir();
	const path = join(dir, "opencode-security", "security.db");
	const db = openDb(path);
	return {
		db,
		dir,
		path,
		cleanup: () => {
			try {
				db.close();
			} catch {
				// ignore
			}
			cleanup();
		},
	};
}

/** Store a user-approved policy (as request_policy_approval would after the user approves). */
export function approvePolicy(db: Db, runId: number, rules: PolicyRuleInput[] = [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }], advisories: string[] = []): number {
	return savePolicy(db, runId, validatePolicy({ rules, advisories }), "test policy", { method: "test", at: new Date().toISOString(), digest: "test" });
}

/** Record the user's scope confirmation and, unless one exists, an approved default policy. */
export function confirm(db: Db, runId: number): void {
	setPendingConfirmation(db, runId, { tool_call_id: "tc1", questions: [{ question: "Confirm scope?" }], answers: "Approve", at: new Date().toISOString() });
	if (!getPolicy(db, runId)) approvePolicy(db, runId);
}

/** A run with confirmed scope, two goals, and one running intent. */
export function activeRun(db: Db, cwd: string) {
	const run = createRun(db, { request: "Review the admin API for access-control issues", sessionId: "s1" });
	confirm(db, run.id);
	const { goal_ids } = defineRun(db, run.id, {
		scope: { targets: [{ kind: "repository", locator: cwd }], modes: ["source_review"], out_of_scope: ["payment gateway"] },
		goals: [
			{ text: "Authorization on tenant endpoints", success_criteria: "each endpoint reviewed" },
			{ text: "Session token handling", success_criteria: "token issuance reviewed" },
		],
		plan_steps: [{ text: "Map endpoints" }],
	});
	const { ids } = addIntents(db, run.id, [{ title: "Review tenant checks in org handlers", objective: "Trace tenant id checks", done_when: "checks recorded", method: "source_review", goal_ids: [goal_ids[0]!] }]);
	queueIntents(db, run.id, ids);
	const intent = claimNextQueued(db, run.id)!;
	return { run, goalIds: goal_ids, intentId: intent.id };
}
