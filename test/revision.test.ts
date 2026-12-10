// Records that later evidence contradicts, confirms, or changes (docs/DESIGN.md §27).
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { type Db, openDb } from "../src/core/db.ts";
import { getAssignment, renderOverviewText, renderWakeChanges } from "../src/core/overview.ts";
import { renderReport } from "../src/core/report.ts";
import { SCHEMA_SQL, SCHEMA_VERSION } from "../src/core/schema.ts";
import {
	addIntents,
	claimNextQueued,
	finalizeIntent,
	getNodeRow,
	judgeRecord,
	listFacts,
	listFindings,
	proveGoal,
	queueIntents,
	recordFacts,
	reportFinding,
	setFindingState,
	setRunLanguage,
	setRunStatus,
	severityCounts,
	upsertComponents,
} from "../src/core/store.ts";
import { seqOf } from "../src/core/refs.ts";
import { invokeTool, PLANNER_TOOLS, type ToolContext, WORKER_TOOLS } from "../src/mcp/tools.ts";
import { collectReport } from "../src/report/collect.ts";
import { activeRun, tempDb, tempDir } from "./helpers.ts";

const finding = (title: string, over: Record<string, unknown> = {}) => ({
	title,
	severity: "high" as const,
	category: "idor",
	description: "d",
	impact: "i",
	evidence: "e",
	verification: { status: "likely" as const, method: "source_review" as const, summary: "not run" },
	remediation: "Check the owner.",
	...over,
});

/** A second running intent, as a later worker. */
function worker(db: Db, runId: number, title: string, parents: number[] = [], method = "behavioral_test"): number {
	const { ids } = addIntents(db, runId, [{ title, objective: "o", done_when: "recorded", method: method as never, parent_ids: parents }]);
	queueIntents(db, runId, ids);
	return claimNextQueued(db, runId)!.id;
}

const goalState = (db: Db, id: number) => getNodeRow(db, id)!.state;

test("a contradiction marks the record as disputed; the planner refutes it, and work built on it is listed", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const f = reportFinding(t.db, intentId, finding("Order lookup has no ownership check"));
		const later = worker(t.db, run.id, "Request another user's order", [f.id]);
		const follow = worker(t.db, run.id, "Write a reproduction script for the order lookup", [f.id]);
		const r = recordFacts(t.db, later, [{ title: "Another user's order is refused with 403", evidence: "curl -> 403", confidence: "observed", contradicts: [f.id] }]);
		assert.match(r.notes![0]!, /marked as disputed; the planner decides/);
		// Still reported, and flagged everywhere it is read.
		assert.equal(getNodeRow(t.db, f.id)!.state, "reported");
		assert.deepEqual(listFindings(t.db, { runId: run.id })[0]!.disputed_by, r.ids);
		const overview = renderOverviewText(t.db, run.id);
		assert.match(overview, /Disputed records \(settle each\):/);
		assert.match(overview, new RegExp(`finding #${seqOf(t.db, f.id)} \\[high, likely\\] .* is contradicted by fact #${seqOf(t.db, r.ids[0])} \\(observed\\)`));
		assert.match(overview, /judge_record: refuted, upheld .*or amended/);
		assert.match(JSON.stringify(getAssignment(t.db, follow, "").upstream), /contradicts this record/);
		assert.throws(() => proveGoal(t.db, run.id, 1, [f.id], "x"), /is disputed by fact/);
		assert.match(renderReport(t.db, run.id, { runDir: t.dir }), /Disputed and not settled when the run ended: contradicted by Fact #/);

		const result = judgeRecord(t.db, run.id, f.id, { decision: "refuted", reason: "The handler checks the owner in middleware." });
		assert.equal(result.state, "dismissed");
		assert.deepEqual(result.intents_built_on_it.map((i: { id: number }) => i.id), [later, follow]);
		assert.deepEqual(result.records_from_those_intents.map((x: { id: number }) => x.id), r.ids);
		const node = getNodeRow(t.db, f.id)!;
		assert.deepEqual(node.body.triage.refuted_by, r.ids);
		assert.equal(node.body.triage.cause, "refuted");
		assert.equal(node.body.disputes[0].status, "accepted");
		assert.equal(severityCounts(t.db, run.id).high, 0);
		assert.doesNotMatch(renderOverviewText(t.db, run.id), /Disputed records/);
		assert.match(JSON.stringify(getAssignment(t.db, follow, "").upstream), /was dismissed \(refuted by fact #\d+\).*Do not rely on it/);
		const report = renderReport(t.db, run.id, { runDir: t.dir });
		assert.match(report, new RegExp(`### Refuted and withdrawn records\\n\\n- Finding #${seqOf(t.db, f.id)} Order lookup has no ownership check · refuted by Fact #${seqOf(t.db, r.ids[0])} \\(Another user's order is refused with 403\\) · The handler checks`));
		assert.doesNotMatch(report, /Triaged findings/);

		// Upheld restores it.
		assert.equal(judgeRecord(t.db, run.id, f.id, { decision: "upheld", reason: "The 403 came from the policy, not the target." }).state, "reported");
		assert.equal(severityCounts(t.db, run.id).high, 1);
		assert.throws(() => judgeRecord(t.db, run.id, f.id, { decision: "upheld", reason: "again" }), /nothing to uphold/);
		assert.throws(() => judgeRecord(t.db, run.id, f.id, { decision: "refuted", reason: "no evidence" }), /refuted needs evidence/);
	} finally {
		t.cleanup();
	}
});

test("facts can be refuted too; an inferred contradiction of an observed record asks for a re-check", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const [fact] = recordFacts(t.db, intentId, [{ title: "The admin route is not reachable without a session", evidence: "curl -> 302", confidence: "observed" }]).ids;
		const later = worker(t.db, run.id, "Read the router", [], "source_review");
		const [against] = recordFacts(t.db, later, [{ title: "The router mounts /admin before the session middleware", evidence: "app.js:40", confidence: "inferred", contradicts: [fact!] }]).ids;
		assert.deepEqual(listFacts(t.db, { runId: run.id }).facts.find((x) => x.id === fact)!.disputed_by, [against]);
		assert.match(renderOverviewText(t.db, run.id), /The contradiction is inferred and the record was observed: dispatch one re-check intent/);
		assert.throws(() => judgeRecord(t.db, run.id, fact!, { decision: "amended", reason: "x", severity: "low" }), /only a finding can be amended/);
		judgeRecord(t.db, run.id, fact!, { decision: "refuted", reason: "Re-check showed the page without a session." });
		assert.equal(listFacts(t.db, { runId: run.id }).facts.some((x) => x.id === fact), false, "a refuted fact leaves the lists");
		assert.match(renderReport(t.db, run.id, { runDir: t.dir }), new RegExp(`- Fact #${seqOf(t.db, fact)} The admin route is not reachable`));
	} finally {
		t.cleanup();
	}
});

test("goals: no other evidence reopens; with other evidence the planner must say keep or reopen; uncited records touch no goal", () => {
	const t = tempDb();
	try {
		const { run, goalIds, intentId } = activeRun(t.db, t.dir);
		const [main, minor, uncited] = recordFacts(t.db, intentId, [
			{ title: "Every tenant endpoint checks the tenant id", evidence: "handlers.js", confidence: "observed" },
			{ title: "The health endpoint needs no tenant", evidence: "health.js", confidence: "observed" },
			{ title: "Logs are written to stdout", evidence: "log.js", confidence: "observed" },
		]).ids as [number, number, number];
		const [only] = recordFacts(t.db, intentId, [{ title: "Tokens expire after 15 minutes", evidence: "jwt.js", confidence: "inferred" }]).ids as [number];
		proveGoal(t.db, run.id, goalIds[0]!, [main, minor], "all reviewed");
		proveGoal(t.db, run.id, goalIds[1]!, [only], "reviewed");
		// The run would have completed; keep it live for the test of what a planner still sees.
		const later = worker(t.db, run.id, "Check behaviour");
		const facts = recordFacts(t.db, later, [
			{ title: "The health endpoint returns tenant data", evidence: "curl", confidence: "observed", contradicts: [minor] },
			{ title: "Tokens never expire", evidence: "curl after 2h", confidence: "observed", contradicts: [only] },
			{ title: "Logs go to a file", evidence: "ls", confidence: "observed", contradicts: [uncited] },
		]);
		assert.equal(facts.notes!.length, 3);
		const overview = renderOverviewText(t.db, run.id);
		assert.match(overview, new RegExp(`evidence for met goal #${seqOf(t.db, goalIds[0])} \\(other evidence: fact #${seqOf(t.db, main)}\\): when refuting, put the goal in keep_goals or reopen_goals`));
		assert.match(overview, new RegExp(`the only evidence for met goal #${seqOf(t.db, goalIds[1])}: refuting it reopens the goal`));

		// Not cited anywhere: no goal changes.
		assert.deepEqual(judgeRecord(t.db, run.id, uncited, { decision: "refuted", reason: "r" }), { id: uncited, state: "dismissed" });
		assert.equal(goalState(t.db, goalIds[0]!), "met");
		// Cited with other evidence: the call is refused until the planner decides.
		assert.throws(() => judgeRecord(t.db, run.id, minor, { decision: "refuted", reason: "r" }), new RegExp(`evidence for goal #${seqOf(t.db, goalIds[0])} \\(met; other evidence: fact #${seqOf(t.db, main)}\\).*keep_goals.*reopen_goals`));
		assert.equal(getNodeRow(t.db, minor)!.state, "recorded", "nothing changed by the refused call");
		const kept = judgeRecord(t.db, run.id, minor, { decision: "refuted", reason: "r", keep_goals: [goalIds[0]!] });
		assert.deepEqual(kept.goals_kept, [goalIds[0]]);
		const goal = getNodeRow(t.db, goalIds[0]!)!;
		assert.equal(goal.state, "met");
		assert.deepEqual(goal.body.resolution.evidence_ids, [main]);
		assert.equal(goal.body.resolution.revisions[0].removed, minor);
		assert.match(renderReport(t.db, run.id, { runDir: t.dir }), new RegExp(`Fact #${seqOf(t.db, main)} \\(Fact #${seqOf(t.db, minor)}: evidence later refuted and removed\\)`));
		// The only evidence: reopened without asking.
		assert.deepEqual(judgeRecord(t.db, run.id, only, { decision: "refuted", reason: "r" }).goals_reopened, [goalIds[1]]);
		const reopened = getNodeRow(t.db, goalIds[1]!)!;
		assert.equal(reopened.state, "open");
		assert.equal(reopened.body.resolution, undefined);
		assert.equal(reopened.body.reopened[0].because, only);
		// It can be proved again with other evidence.
		proveGoal(t.db, run.id, goalIds[1]!, [facts.ids[1]!], "now proved as a weakness");
		// reopen_goals on request.
		const [again] = recordFacts(t.db, later, [{ title: "One tenant endpoint skips the check", evidence: "curl", confidence: "observed", contradicts: [main] }]).ids;
		void again;
		const extra = recordFacts(t.db, intentId, [{ title: "Tenant checks are in middleware", evidence: "mw.js", confidence: "observed" }]).ids[0]!;
		t.db.prepare("INSERT INTO edges(run_id, src, dst, rel) VALUES (?,?,?, 'proves')").run(run.id, extra, goalIds[0]!);
		assert.deepEqual(judgeRecord(t.db, run.id, main, { decision: "refuted", reason: "r", reopen_goals: [goalIds[0]!] }).goals_reopened, [goalIds[0]]);
		assert.equal((t.db.prepare("SELECT COUNT(*) c FROM edges WHERE dst = ? AND rel = 'proves'").get(goalIds[0]!) as { c: number }).c, 0);
	} finally {
		t.cleanup();
	}
});

test("set_finding_state dismissed settles goals the same way", () => {
	const t = tempDb();
	try {
		const { run, goalIds, intentId } = activeRun(t.db, t.dir);
		const a = reportFinding(t.db, intentId, finding("Order lookup has no ownership check"));
		const b = reportFinding(t.db, intentId, finding("Invoice export leaks other tenants", { category: "data-leakage" }));
		proveGoal(t.db, run.id, goalIds[0]!, [a.id, b.id], "two weaknesses");
		assert.throws(() => setFindingState(t.db, run.id, a.id, { state: "dismissed", reason: "accepted risk" }), /keep_goals/);
		assert.deepEqual(setFindingState(t.db, run.id, a.id, { state: "dismissed", reason: "accepted risk", keep_goals: [goalIds[0]!] }).goals_kept, [goalIds[0]]);
		assert.deepEqual(setFindingState(t.db, run.id, b.id, { state: "dismissed", reason: "not a weakness" }).goals_reopened, [goalIds[0]]);
	} finally {
		t.cleanup();
	}
});

test("a worker withdraws its own record at once, unless a met goal rests on it", () => {
	const t = tempDb();
	try {
		const { run, goalIds, intentId } = activeRun(t.db, t.dir);
		const own = reportFinding(t.db, intentId, finding("Debug endpoint is exposed"));
		const cited = reportFinding(t.db, intentId, finding("Password reset token is predictable", { category: "weak-authentication" }));
		proveGoal(t.db, run.id, goalIds[0]!, [cited.id], "proved");
		const r = recordFacts(t.db, intentId, [
			{ title: "The debug endpoint exists only in the test build", evidence: "Dockerfile", confidence: "observed", contradicts: [own.id] },
			{ title: "The reset token comes from crypto.randomBytes", evidence: "reset.js:12", confidence: "observed", contradicts: [cited.id] },
		]);
		assert.match(r.notes![0]!, /your own record: it is withdrawn/);
		assert.match(r.notes![1]!, /the planner decides/);
		const withdrawn = getNodeRow(t.db, own.id)!;
		assert.equal(withdrawn.state, "dismissed");
		assert.equal(withdrawn.body.triage.cause, "retracted");
		assert.equal(getNodeRow(t.db, cited.id)!.state, "reported");
		assert.match(renderReport(t.db, run.id, { runDir: t.dir }), /withdrawn by the worker that recorded it · refuted by Fact #/);
		// The planner can bring it back.
		assert.equal(judgeRecord(t.db, run.id, own.id, { decision: "upheld", reason: "The test build is what is deployed." }).state, "reported");
		// Bad targets.
		assert.throws(() => recordFacts(t.db, intentId, [{ title: "x", evidence: "e", confidence: "observed", contradicts: [goalIds[0]!] }]), /not a fact or finding/);
		assert.throws(() => recordFacts(t.db, intentId, [{ title: "x", evidence: "e", confidence: "observed", contradicts: [own.id], confirms: [own.id] }]), /cannot both/);
		assert.equal(listFacts(t.db, { runId: run.id }).total, 2, "a refused call records nothing");
		const second = reportFinding(t.db, intentId, finding("Verbose errors"));
		recordFacts(t.db, intentId, [{ title: "Errors are generic in production mode", evidence: "curl", confidence: "observed", contradicts: [second.id] }]);
		finalizeIntent(t.db, intentId, "done", {}, "system", "ok");
		assert.match(renderWakeChanges(t.db, [intentId], []), new RegExp(`The worker withdrew its own finding #${seqOf(t.db, second.id)}`));
	} finally {
		t.cleanup();
	}
});

test("confirms: an observed fact makes a likely finding confirmed, with history; an inferred one does not", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const f = reportFinding(t.db, intentId, finding("Order lookup has no ownership check"));
		const dup = reportFinding(t.db, intentId, finding("Order lookup lacks an owner check"));
		setFindingState(t.db, run.id, dup.id, { state: "duplicate", duplicate_of: f.id, reason: "same" });
		const later = worker(t.db, run.id, "Request another user's order", [f.id]);
		assert.match(recordFacts(t.db, later, [{ title: "The code path has no check", evidence: "orders.js:20", confidence: "inferred", confirms: [f.id] }]).notes![0]!, /stays likely/);
		assert.equal(listFindings(t.db, { runId: run.id })[0]!.verification_status, "likely");
		assert.throws(() => recordFacts(t.db, later, [{ title: "x", evidence: "e", confidence: "observed", confirms: [dup.id] }]), new RegExp(`duplicate of finding #${seqOf(t.db, f.id)}; name that finding`));
		const r = recordFacts(t.db, later, [{ title: "Another user's order is returned", evidence: "curl -> 200 with bob's order", confidence: "observed", confirms: [f.id] }]);
		assert.match(r.notes![0]!, /is now confirmed/);
		const row = listFindings(t.db, { runId: run.id })[0]!;
		assert.equal(row.verification_status, "confirmed");
		assert.equal(row.verification_method, "behavioral_observation", "the method of the confirming intent");
		const node = getNodeRow(t.db, f.id)!;
		assert.equal(node.body.verification.status, "confirmed");
		assert.equal(node.body.verification.summary, `not run Confirmed by fact #${seqOf(t.db, r.ids[0])}.`, "the summary written when it was likely says by what it is confirmed");
		assert.deepEqual(
			node.body.amendments.map((a: Record<string, unknown>) => [a.field, a.from, a.to, a.by, a.evidence_ids]),
			[["verification", "likely", "confirmed", `worker:${later}`, r.ids]],
		);
		assert.match(recordFacts(t.db, later, [{ title: "Also with a third account", evidence: "curl", confidence: "observed", confirms: [f.id] }]).notes![0]!, /already confirmed/);
		finalizeIntent(t.db, later, "done", {}, "system", "ok");
		const wake = renderWakeChanges(t.db, [later], []);
		assert.match(wake, new RegExp(`fact #${seqOf(t.db, r.ids[0])} confirmed finding #${seqOf(t.db, f.id)}: it is now confirmed`));
		assert.match(wake, /supports finding #\d+ but is inferred/);
		const report = renderReport(t.db, run.id, { runDir: t.dir });
		assert.match(report, /\*\*Confirmed by\*\*\n\n- Fact #\d+ \(inferred\) The code path has no check: orders\.js:20\n- Fact #\d+ \(observed\) Another user's order is returned: curl -> 200 with bob's order\n- Fact #\d+ \(observed\) Also with a third account/);
		assert.match(report, new RegExp(`\\*\\*Changes after the report\\*\\*\\n\\n- .* · verification likely → confirmed · Intent #${seqOf(t.db, later)} · Fact #${seqOf(t.db, r.ids[0])} \\(Another user's order is returned\\)`));

		// The planner amends: severity down with a reason, and back to likely.
		assert.throws(() => judgeRecord(t.db, run.id, f.id, { decision: "amended", reason: "r" }), /needs severity, verification_status, changes, or accept/);
		assert.throws(() => judgeRecord(t.db, run.id, f.id, { decision: "amended", reason: "r", severity: "high" }), /already has these values/);
		const amended = judgeRecord(t.db, run.id, f.id, { decision: "amended", reason: "Only order ids of the same organisation are returned.", severity: "medium", verification_status: "likely", evidence_ids: r.ids });
		assert.deepEqual(amended.amended, ["severity high -> medium", "verification confirmed -> likely"]);
		assert.deepEqual(severityCounts(t.db, run.id), { critical: 0, high: 0, medium: 1, low: 0, info: 0 });
		assert.match(renderReport(t.db, run.id, { runDir: t.dir }), /severity high → medium · planner · Fact #\d+ \(Another user's order is returned\): Only order ids of the same organisation/);
	} finally {
		t.cleanup();
	}
});

test("amended settles a contradiction that only narrows the finding", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const f = reportFinding(t.db, intentId, finding("Any user can read every order", { severity: "critical" }));
		const later = worker(t.db, run.id, "Try as a plain user");
		recordFacts(t.db, later, [{ title: "Only support staff can read other users' orders", evidence: "curl", confidence: "observed", contradicts: [f.id] }]);
		judgeRecord(t.db, run.id, f.id, { decision: "amended", reason: "Needs the support role.", severity: "medium" });
		const node = getNodeRow(t.db, f.id)!;
		assert.equal(node.state, "reported");
		assert.equal(node.body.disputes[0].status, "amended");
		assert.equal(node.body.amendments[0].evidence_ids.length, 1, "the contradicting fact is the evidence");
		assert.doesNotMatch(renderOverviewText(t.db, run.id), /Disputed records/);
	} finally {
		t.cleanup();
	}
});

test("revises: other workers propose changes; the planner accepts some, overrides fields, and the report shows only the values now", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const { ids: c } = upsertComponents(t.db, run.id, "w", t.dir, [
			{ ref: "list", kind: "code.function", locator: "src/orders.js#listOrders" },
			{ ref: "support", kind: "code.function", locator: "src/support.js#listAll" },
		]);
		const f = reportFinding(t.db, intentId, finding("Any user can read every order", { severity: "critical", cwe: "CWE-639", impact: "Every user reads every order.", affected_component_ids: [c.list!] }));
		const later = worker(t.db, run.id, "Try as a plain user");
		const other = worker(t.db, run.id, "Read the support routes", [], "source_review");

		assert.throws(() => recordFacts(t.db, later, [{ title: "x", evidence: "e", confidence: "observed", contradicts: [f.id], revises: [{ finding: f.id, severity: "low" }] }]), /cannot both contradict and revise/);
		assert.throws(() => recordFacts(t.db, later, [{ title: "x", evidence: "e", confidence: "observed", revises: [{ finding: f.id }] }]), /names no change/);
		assert.throws(() => recordFacts(t.db, later, [{ title: "x", evidence: "e", confidence: "observed", revises: [{ finding: f.id, category: "nonsense" }] }]), /category must be one of/);
		const r1 = recordFacts(t.db, later, [
			{
				title: "Only support staff can read other users' orders",
				evidence: "curl as alice -> 403; as support -> 200",
				confidence: "observed",
				revises: [{ finding: f.id, severity: "medium", impact: "Support staff read every order.", affected_component_ids: [c.support!] }],
			},
		]);
		assert.match(r1.notes![0]!, /A change of severity, affected_component_ids, impact of finding #\d+ is proposed; the planner decides/);
		const r2 = recordFacts(t.db, other, [{ title: "The support route is named listAll", evidence: "support.js:3", confidence: "inferred", revises: [{ finding: f.id, title: "Support staff can read every order" }] }]);
		assert.equal(listFindings(t.db, { runId: run.id })[0]!.severity, "critical", "nothing changes before the planner decides");
		assert.deepEqual(getNodeRow(t.db, f.id)!.body.revisions.map((x: { status: string }) => x.status), ["open", "open"]);
		const overview = renderOverviewText(t.db, run.id);
		assert.match(overview, /Proposed changes of findings \(decide each\):/);
		assert.match(overview, new RegExp(`fact #${seqOf(t.db, r1.ids[0])} \\(observed\\) "Only support staff.*" proposes severity medium; affected components #${c.support}; impact "Support staff read every order\\."`));

		assert.throws(() => judgeRecord(t.db, run.id, f.id, { decision: "amended", reason: "r", accept: [r1.ids[0]!, f.id] }), /proposes no open change/);
		const amended = judgeRecord(t.db, run.id, f.id, {
			decision: "amended",
			reason: "Only the support role reads other users' orders.",
			accept: r1.ids,
			changes: { impact: "Staff with the support role read every customer's orders." },
		});
		assert.deepEqual(amended.amended, ["severity critical -> medium", "affected_components", "impact"]);
		assert.deepEqual(amended.proposals, { accepted: r1.ids, rejected: r2.ids });
		const node = getNodeRow(t.db, f.id)!;
		assert.equal(node.title, "Any user can read every order", "the rejected proposal changed nothing");
		assert.equal(node.body.impact, "Staff with the support role read every customer's orders.", "changes overrides the accepted proposal");
		assert.deepEqual(node.body.revisions.map((x: { status: string }) => x.status), ["accepted", "rejected"]);
		const row = listFindings(t.db, { runId: run.id })[0]!;
		assert.deepEqual([row.severity, row.affected_components.map((x: { id: number }) => x.id)], ["medium", [c.support]]);
		assert.doesNotMatch(renderOverviewText(t.db, run.id), /Proposed changes of findings/);
		const report = renderReport(t.db, run.id, { runDir: t.dir });
		assert.match(report, /Staff with the support role read every customer's orders\./);
		assert.doesNotMatch(report, /Every user reads every order\.|Support staff read every order\./, "values a change replaced are not shown");
		assert.match(report, /severity critical → medium · planner/);

		// The planner changes the category and removes the CWE.
		judgeRecord(t.db, run.id, f.id, { decision: "amended", reason: "It is a missing role check.", changes: { category: "broken-access-control", cwe: null } });
		const attrs = listFindings(t.db, { runId: run.id })[0]!;
		assert.deepEqual([attrs.category, attrs.cwe], ["broken-access-control", null]);
	} finally {
		t.cleanup();
	}
});

test("revises: a worker's own finding changes at once; upheld rejects proposals; dismissing closes them", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const f = reportFinding(t.db, intentId, finding("Order lookup has no ownership check"));
		const own = recordFacts(t.db, intentId, [{ title: "The lookup is GET /orders/:id", evidence: "routes.js:9", confidence: "observed", revises: [{ finding: f.id, title: "GET /orders/:id has no ownership check" }] }]);
		assert.match(own.notes![0]!, /is your own finding: title changed/);
		assert.equal(getNodeRow(t.db, f.id)!.title, "GET /orders/:id has no ownership check");
		assert.match(recordFacts(t.db, intentId, [{ title: "same", evidence: "e", confidence: "observed", revises: [{ finding: f.id, title: "GET /orders/:id has no ownership check" }] }]).notes![0]!, /already has these values/);

		const later = worker(t.db, run.id, "Check the impact");
		recordFacts(t.db, later, [{ title: "Only ids of the same organisation", evidence: "curl", confidence: "observed", revises: [{ finding: f.id, severity: "low" }] }]);
		judgeRecord(t.db, run.id, f.id, { decision: "upheld", reason: "Organisations share no data; the impact stands." });
		assert.equal(getNodeRow(t.db, f.id)!.body.revisions[0].status, "rejected");
		assert.equal(listFindings(t.db, { runId: run.id })[0]!.severity, "high");
		assert.throws(() => judgeRecord(t.db, run.id, f.id, { decision: "upheld", reason: "again" }), /nothing to uphold/);

		recordFacts(t.db, later, [{ title: "Another proposal", evidence: "curl", confidence: "observed", revises: [{ finding: f.id, remediation: "Filter by owner." }] }]);
		setFindingState(t.db, run.id, f.id, { state: "dismissed", reason: "Not a weakness." });
		assert.equal(getNodeRow(t.db, f.id)!.body.revisions[1].status, "rejected");
		assert.match(recordFacts(t.db, later, [{ title: "late", evidence: "e", confidence: "observed", revises: [{ finding: f.id, remediation: "x" }] }]).notes![0]!, /is dismissed; nothing is changed/);
	} finally {
		t.cleanup();
	}
});

test("the tools take revises and accept by the numbers shown", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const f = reportFinding(t.db, intentId, finding("Order lookup has no ownership check"));
		const later = worker(t.db, run.id, "Check the impact");
		const call = (ctx: ToolContext, name: string, args: unknown) => {
			const r = invokeTool((ctx.role === "planner" ? PLANNER_TOOLS : WORKER_TOOLS).find((d) => d.name === name)!, ctx, args);
			return { ...r, value: r.isError ? undefined : JSON.parse(r.text) };
		};
		const recorded = call({ db: t.db, role: "worker", cwd: t.dir, intentId: later }, "record_facts", {
			facts: [{ title: "Only ids of the same organisation", evidence: "curl", confidence: "observed", revises: [{ finding_id: seqOf(t.db, f.id), severity: "medium", cwe: null }] }],
		});
		assert.equal(recorded.isError, false, recorded.text);
		const judged = call({ db: t.db, role: "planner", cwd: t.dir }, "judge_record", { node_id: `finding #${seqOf(t.db, f.id)}`, decision: "amended", reason: "Same organisation only.", accept: [`fact #${recorded.value.ids[0]}`] });
		assert.equal(judged.isError, false, judged.text);
		assert.deepEqual(judged.value.amended, ["severity high -> medium"], "the CWE was already none");
		assert.match(JSON.stringify(call({ db: t.db, role: "planner", cwd: t.dir }, "get_node", { id: `finding #${seqOf(t.db, f.id)}` }).value.body.revisions), /"fact":"fact #\d+".*"status":"accepted"/);
	} finally {
		t.cleanup();
	}
});

test("a confirmation's sentence in the summary follows the run's language", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		setRunLanguage(t.db, run.id, { name: "Korean", fixed: true });
		const f = reportFinding(t.db, intentId, finding("주문 조회에 소유자 확인이 없음", { verification: { status: "likely", method: "source_review", summary: "코드 경로만 확인함." } }));
		const later = worker(t.db, run.id, "다른 사용자의 주문 요청");
		const r = recordFacts(t.db, later, [{ title: "다른 사용자의 주문이 반환됨", evidence: "curl -> 200", confidence: "observed", confirms: [f.id] }]);
		assert.equal(getNodeRow(t.db, f.id)!.body.verification.summary, `코드 경로만 확인함. 확인 근거: fact #${seqOf(t.db, r.ids[0])}.`);
	} finally {
		t.cleanup();
	}
});

test("records of a prior run are linked, never changed; workers and the combined report see the link", () => {
	const t = tempDb();
	try {
		const first = activeRun(t.db, t.dir);
		const old = reportFinding(t.db, first.intentId, finding("Order lookup has no ownership check"));
		const other = reportFinding(t.db, first.intentId, finding("Invoice export leaks other tenants", { category: "data-leakage" }));
		setRunStatus(t.db, first.run.id, "completed", "test");
		const second = activeRun(t.db, t.dir);
		const r = recordFacts(t.db, second.intentId, [
			{ title: "The order lookup now checks the owner", evidence: "curl -> 403", confidence: "observed", contradicts: [old.id] },
			{ title: "The invoice export still leaks", evidence: "curl -> 200", confidence: "observed", confirms: [other.id] },
		]);
		assert.match(r.notes![0]!, new RegExp(`belongs to run #${first.run.id}: the contradiction is linked and that run's record is unchanged`));
		assert.match(r.notes![1]!, /Report the weakness in this run/);
		const before = getNodeRow(t.db, old.id)!;
		assert.equal(before.state, "reported");
		assert.equal(before.body.disputes, undefined);
		assert.equal(listFindings(t.db, { runId: first.run.id }).find((x) => x.id === other.id)!.verification_status, "likely");
		assert.throws(() => judgeRecord(t.db, second.run.id, old.id, { decision: "refuted", reason: "r", evidence_ids: r.ids }), /records of other runs are not changed/);
		finalizeIntent(t.db, second.intentId, "done", {}, "system", "ok");
		assert.match(renderWakeChanges(t.db, [second.intentId], []), new RegExp(`fact #${seqOf(t.db, r.ids[0])} contradicts finding #${seqOf(t.db, old.id)} of run #${first.run.id}`));
		const next = worker(t.db, second.run.id, "Follow up on the old finding", [old.id]);
		assert.deepEqual((getAssignment(t.db, next, "").upstream as Array<{ contradicted_by?: string[] }>)[0]!.contradicted_by, [`fact #${seqOf(t.db, r.ids[0])}`]);
		setRunStatus(t.db, second.run.id, "completed", "test");
		const input = collectReport(t.db)!;
		assert.deepEqual(input.findings.find((x) => x.id === old.id)!.otherRunFacts, [{ id: r.ids[0], number: seqOf(t.db, r.ids[0]), runId: second.run.id, rel: "contradicts", title: "The order lookup now checks the owner" }]);
		assert.equal(input.findings.find((x) => x.id === other.id)!.otherRunFacts[0]!.rel, "confirms");
	} finally {
		t.cleanup();
	}
});

test("a database from before these relations is upgraded in place", () => {
	const t = tempDir();
	try {
		const path = join(t.dir, "opencode-security", "security.db");
		mkdirSync(dirname(path), { recursive: true });
		const old = new DatabaseSync(path);
		old.exec("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO meta VALUES ('schema_version', '3');");
		old.exec(SCHEMA_SQL.replace(/,'contradicts','confirms'/, ""));
		assert.throws(() => old.exec("INSERT INTO runs(id, request, status, created_at) VALUES (1, 'r', 'active', 'now'); INSERT INTO nodes(id, run_id, kind, state, title, author, created_at, updated_at) VALUES (1,1,'fact','recorded','a','w','n','n'),(2,1,'fact','recorded','b','w','n','n'); INSERT INTO edges VALUES (1,1,2,'contradicts')"), /CHECK/);
		old.exec("INSERT INTO edges VALUES (1,1,2,'derived_from')");
		old.close();
		const db = openDb(path);
		db.exec("INSERT INTO edges VALUES (1,1,2,'contradicts')");
		assert.deepEqual((db.prepare("SELECT rel FROM edges ORDER BY rel").all() as Array<{ rel: string }>).map((r) => r.rel), ["contradicts", "derived_from"]);
		assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'idx_edges_dst'").get());
		assert.equal((db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string }).value, String(SCHEMA_VERSION));
		db.close();
	} finally {
		t.cleanup();
	}
});
