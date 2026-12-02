import assert from "node:assert/strict";
import { seqOf } from "../src/core/refs.ts";
import { test } from "node:test";
import {
	abandonGoal,
	addIntents,
	claimNextQueued,
	completeIntent,
	countOpenGoals,
	createRun,
	defineRun,
	finalizeIntent,
	getLiveRun,
	getNodeDetail,
	intentCounts,
	listFacts,
	listFindings,
	maxEventId,
	proveGoal,
	queueIntents,
	recordFacts,
	reportFinding,
	requestCancel,
	ReviewError,
	searchHistory,
	setRunStatus,
	upsertComponents,
} from "../src/core/store.ts";
import { activeRun, confirm, tempDb } from "./helpers.ts";

test("only one live run per database", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "first" });
		assert.equal(getLiveRun(t.db)?.id, run.id);
		assert.throws(() => createRun(t.db, { request: "second" }), ReviewError);
		setRunStatus(t.db, run.id, "aborted", "user", "test");
		assert.equal(getLiveRun(t.db), undefined);
		createRun(t.db, { request: "third" });
	} finally {
		t.cleanup();
	}
});

test("define_run requires a recorded user confirmation", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "r" });
		const input = { scope: { targets: [{ kind: "repository", locator: t.dir }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] };
		assert.throws(() => defineRun(t.db, run.id, input), /security_ask_user/);
		confirm(t.db, run.id);
		const { goal_ids } = defineRun(t.db, run.id, input);
		assert.equal(goal_ids.length, 1);
		assert.equal(getLiveRun(t.db)?.status, "active");
	} finally {
		t.cleanup();
	}
});

test("intents: scoping blocks, duplicates are flagged, queue respects priority", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "r" });
		assert.throws(() => addIntents(t.db, run.id, [{ title: "x", objective: "y", done_when: "checks recorded", method: "source_review" }]), /define_run/);
		confirm(t.db, run.id);
		defineRun(t.db, run.id, { scope: { targets: [{ kind: "repository", locator: t.dir }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		const a = addIntents(t.db, run.id, [
			{ title: "Review session token issuance logic", objective: "Check token expiry and signing", done_when: "checks recorded", method: "source_review", priority: 3 },
			{ title: "Review upload handler", objective: "Check file type validation", done_when: "checks recorded", method: "source_review", priority: 9 },
		]);
		const dup = addIntents(t.db, run.id, [{ title: "Review session token issuance logic again", objective: "Check token expiry and signing", done_when: "checks recorded", method: "source_review" }]);
		assert.deepEqual(dup.possible_duplicates["0"], [a.ids[0]]);
		queueIntents(t.db, run.id, a.ids);
		assert.equal(claimNextQueued(t.db, run.id)?.id, a.ids[1], "higher priority first");
		assert.equal(intentCounts(t.db, run.id).running, 1);
		const skipped = queueIntents(t.db, run.id, [a.ids[1]!]);
		assert.match(skipped.skipped[String(a.ids[1])]!, /running/);
	} finally {
		t.cleanup();
	}
});

test("worker writes are bound to a running intent", () => {
	const t = tempDb();
	try {
		const { run, goalIds, intentId } = activeRun(t.db, t.dir);
		const { ids } = upsertComponents(t.db, run.id, `worker:${intentId}`, t.dir, [
			{ ref: "ep", kind: "web.endpoint", locator: "GET https://Admin.Example.com/orgs/42/members?x=1" },
			{ ref: "fn", kind: "code.function", locator: "src/org.ts#OrgController.listMembers" },
		], [{ from: "ep", to: "fn", rel: "implemented_by" }]);
		const facts = recordFacts(t.db, intentId, [{ title: "listMembers checks only authentication", evidence: "src/org.ts:42 no tenant check", confidence: "observed", component_ids: [ids.fn!] }]);
		const finding = reportFinding(t.db, intentId, {
			title: "Missing tenant check on member listing",
			severity: "high",
			category: "Broken_Access_Control",
			cwe: "CWE-639",
			affected_component_ids: [ids.ep!],
			description: "d",
			impact: "i",
			evidence: "e",
			verification: { status: "confirmed", method: "source_review", summary: "traced" },
			remediation: "Check org membership before querying.",
		});
		completeIntent(t.db, intentId, { outcome: "done", summary: "found one issue" });
		assert.throws(() => completeIntent(t.db, intentId, { outcome: "done", summary: "again" }), /already/);
		const detail = getNodeDetail(t.db, finding.id);
		assert.equal(detail.attrs.category, "broken-access-control");
		assert.equal(listFindings(t.db, { runId: run.id })[0]!.affected_components[0].name, "GET /orgs/{id}/members");
		finalizeIntent(t.db, intentId, "done", {}, "system", "ok");
		assert.throws(() => recordFacts(t.db, intentId, [{ title: "late", evidence: "x", confidence: "observed" }]), /running/);

		assert.throws(() => proveGoal(t.db, run.id, goalIds[0]!, [], "no evidence"), /evidence/);
		assert.equal(proveGoal(t.db, run.id, goalIds[0]!, [finding.id, facts.ids[0]!], "endpoint reviewed").open_goals, 1);
		assert.equal(abandonGoal(t.db, run.id, goalIds[1]!, "user agreed").open_goals, 0);
		assert.equal(countOpenGoals(t.db, run.id), 0);
		assert.ok(maxEventId(t.db, run.id) > 5);
	} finally {
		t.cleanup();
	}
});

test("components are normalized and idempotent across calls", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const a = upsertComponents(t.db, run.id, "w", t.dir, [{ ref: "a", kind: "web.endpoint", locator: "get https://admin.example.com:443/orgs/7/members/" }]);
		const b = upsertComponents(t.db, run.id, "w", t.dir, [{ ref: "b", kind: "web.endpoint", locator: "GET https://ADMIN.example.com/orgs/99/members" }]);
		assert.equal(a.ids.a, b.ids.b);
		const origin = t.db.prepare("SELECT COUNT(*) c FROM components WHERE kind = 'web.origin'").get() as { c: number };
		assert.equal(origin.c, 1, "implied origin created once");
		assert.throws(() => upsertComponents(t.db, run.id, "w", t.dir, [{ ref: "x", kind: "web.parameter", locator: "nope" }]), ReviewError);
		void intentId;
	} finally {
		t.cleanup();
	}
});

test("cancel: queued intents cancel immediately, running ones are marked for stop", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const more = addIntents(t.db, run.id, [{ title: "Another direction entirely", objective: "something else", done_when: "checks recorded", method: "behavioral_test" }]);
		queueIntents(t.db, run.id, more.ids);
		assert.equal(requestCancel(t.db, run.id, more.ids[0]!, "duplicate").state, "cancelled");
		const running = requestCancel(t.db, run.id, intentId, "off scope");
		assert.equal(running.state, "running");
		assert.equal(running.body.cancel.reason, "off scope");
	} finally {
		t.cleanup();
	}
});

test("search_history uses trigram FTS (works for Korean substrings) and excludes the live run", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		recordFacts(t.db, intentId, [{ title: "세션토큰만료 설정이 없음", evidence: "jwt.sign without expiresIn", confidence: "observed" }]);
		assert.equal(searchHistory(t.db, { q: "토큰만" }).length, 1);
		assert.equal(searchHistory(t.db, { q: "expiresIn" }).length, 1);
		assert.equal(searchHistory(t.db, { q: "토큰만", excludeRunId: run.id }).length, 0);
		assert.equal(listFacts(t.db, { runId: run.id, q: "jwt" }).total, 1);
	} finally {
		t.cleanup();
	}
});

test("duplicate findings: similarity hint, triage moves goal evidence and components", async () => {
	const { setFindingState, similarFindings, listFindings: lf, severityCounts } = await import("../src/core/store.ts");
	const { renderReport } = await import("../src/core/report.ts");
	const t = tempDb();
	try {
		const { run, goalIds, intentId } = activeRun(t.db, t.dir);
		const { ids } = upsertComponents(t.db, run.id, "w", t.dir, [{ ref: "fn", kind: "code.function", locator: "src/auth.js#userFromToken" }]);
		const base = {
			severity: "critical" as const,
			category: "session-management",
			description: "d",
			impact: "i",
			evidence: "e",
			verification: { status: "confirmed" as const, method: "source_review" as const, summary: "s" },
			remediation: "Sign tokens.",
		};
		const a = reportFinding(t.db, intentId, { ...base, title: "Session tokens are unsigned and forgeable", affected_component_ids: [ids.fn!] });
		const b = reportFinding(t.db, intentId, { ...base, title: "Session token is unsigned base64 user id" });
		assert.deepEqual(similarFindings(t.db, b.id), [a.id]);
		proveGoal(t.db, run.id, goalIds[0]!, [b.id], "via b");
		assert.throws(() => setFindingState(t.db, run.id, b.id, { state: "duplicate", reason: "same" }), /duplicate_of/);
		setFindingState(t.db, run.id, b.id, { state: "duplicate", duplicate_of: a.id, reason: "same root cause" });
		assert.equal(lf(t.db, { runId: run.id }).length, 1);
		assert.equal(severityCounts(t.db, run.id).critical, 1);
		const proves = t.db.prepare("SELECT src FROM edges WHERE dst = ? AND rel = 'proves' ORDER BY src").all(goalIds[0]!) as Array<{ src: number }>;
		assert.ok(proves.some((p) => p.src === a.id), "goal evidence moved to the kept finding");
		const report = renderReport(t.db, run.id, { runDir: t.dir });
		assert.match(report, new RegExp(`Finding #${seqOf(t.db, b.id)} duplicate of Finding #${seqOf(t.db, a.id)}`));
		assert.match(report, /UTC[+-]\d{2}/);
	} finally {
		t.cleanup();
	}
});
