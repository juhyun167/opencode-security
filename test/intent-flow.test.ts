// Survey -> fan-out flow: done_when, structured leads, and read access to upstream artifacts.
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { getAssignment, REQUEST_INLINE_MAX, requestFile, renderWakeChanges, runOverview } from "../src/core/overview.ts";
import { renderReport } from "../src/core/report.ts";
import { deleteRun, deletionPreview } from "../src/core/runs.ts";
import {
	addIntents,
	getNodeRow,
	listGoals,
	proveGoal,
	reportFinding,
	setFindingState,
	setRunStatus,
	claimNextQueued,
	completeIntent,
	derivedIntents,
	finalizeIntent,
	queueIntents,
	recordFacts,
	upsertComponents,
	upstreamIntents,
	workerReport,
} from "../src/core/store.ts";
import { seqOf } from "../src/core/refs.ts";
import { activeRun, tempDb } from "./helpers.ts";

/** runs/<run>/intents/<intent number> (docs/DESIGN.md §33). */
const artifactDir = (root: string, id: number) => join(root, "opencode-security", "runs", "1", "intents", String(id));

test("done_when is required and reaches the worker assignment", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		assert.throws(() => addIntents(t.db, run.id, [{ title: "x", objective: "y", method: "source_review" } as any]), /done_when/);
		assert.throws(() => addIntents(t.db, run.id, [{ title: "x", objective: "y", done_when: "  ", method: "source_review" }]), /done_when/);
		const a = getAssignment(t.db, intentId, artifactDir(t.dir, intentId));
		assert.equal(a.intent.done_when, "checks recorded");
		assert.deepEqual(a.upstream_artifacts, []);
	} finally {
		t.cleanup();
	}
});

test("leads are validated, shown in the wake, and tracked until followed up", () => {
	const t = tempDb();
	try {
		const { run, intentId: survey } = activeRun(t.db, t.dir);
		const comp = upsertComponents(t.db, run.id, `worker:${survey}`, t.dir, [{ ref: "c", kind: "code.function", locator: "src/Exchange.kt#convert" }]).ids.c!;
		assert.throws(
			() => completeIntent(t.db, survey, { outcome: "done", summary: "s", leads: [{ title: "x", evidence: "e", component_ids: [99999] }] }),
			/component #99999/,
		);
		completeIntent(t.db, survey, {
			outcome: "done",
			summary: "Decompiled the jar and mapped 14 endpoints.",
			leads: [
				{ title: "Currency conversion rounds in the user's favor", evidence: "src/Exchange.kt:42 uses HALF_UP on both legs", component_ids: [comp] },
				{ title: "Transfer amount sign is not checked", evidence: "src/Transfer.kt:18 no amount > 0 check" },
			],
		});
		finalizeIntent(t.db, survey, "done", {}, "system", "ok");

		const wake = renderWakeChanges(t.db, [survey], []);
		const n = seqOf(t.db, survey);
		assert.match(wake, new RegExp(`Leads from intent #${n} \\(.*parent_ids \\["intent #${n}"\\]\\)`));
		assert.match(wake, /L1\. Currency conversion rounds in the user's favor · evidence: src\/Exchange\.kt:42 .* · components #\d+/);
		assert.match(wake, /L2\. Transfer amount sign is not checked/);

		let report = renderReport(t.db, run.id, { runDir: t.dir, language: "en", version: "test" });
		assert.match(report, /Lead from intent #\d+ not followed up: Currency conversion/);

		const { ids } = addIntents(t.db, run.id, [
			{ title: "Verify rounding in currency conversion", objective: "o", done_when: "finding or negative fact recorded", method: "mixed", parent_ids: [survey] },
		]);
		assert.deepEqual(derivedIntents(t.db, survey), ids);
		assert.deepEqual(workerReport(t.db, run.id, survey).followed_up_by_intents, ids);
		report = renderReport(t.db, run.id, { runDir: t.dir, language: "en", version: "test" });
		assert.doesNotMatch(report, /not followed up/);
		assert.match(report, /\| Intent \| Method \| Done when \| Outcome \|/);
		assert.match(report, /\| Intent #\d+ Verify rounding in currency conversion \| mixed \| finding or negative fact recorded \| open \|/);
	} finally {
		t.cleanup();
	}
});

test("upstream artifacts come from parent intents and from the intents behind parent facts", () => {
	const t = tempDb();
	try {
		const { run, intentId: survey } = activeRun(t.db, t.dir);
		const fact = recordFacts(t.db, survey, [{ title: "Flag is returned by /api/shop/flag for balance >= 1000000", evidence: "ShopController.kt:30", confidence: "observed" }]).ids[0]!;
		completeIntent(t.db, survey, { outcome: "done", summary: "Decompiled sources are in src/." });
		finalizeIntent(t.db, survey, "done", {}, "system", "ok");
		mkdirSync(join(artifactDir(t.dir, seqOf(t.db, survey)!), "src", "com"), { recursive: true });
		writeFileSync(join(artifactDir(t.dir, seqOf(t.db, survey)!), "endpoints.md"), "# endpoints\n");

		const { ids } = addIntents(t.db, run.id, [
			{ title: "Verify via parent intent", objective: "o", done_when: "d", method: "mixed", parent_ids: [survey] },
			{ title: "Verify via parent fact", objective: "o2", done_when: "d", method: "mixed", parent_ids: [fact] },
			{ title: "Unrelated direction", objective: "o3", done_when: "d", method: "mixed" },
		]);
		assert.deepEqual(upstreamIntents(t.db, ids[0]!), [survey]);
		assert.deepEqual(upstreamIntents(t.db, ids[1]!), [survey]);
		assert.deepEqual(upstreamIntents(t.db, ids[2]!), []);

		queueIntents(t.db, run.id, ids);
		const child = claimNextQueued(t.db, run.id)!.id;
		const a = getAssignment(t.db, child, artifactDir(t.dir, seqOf(t.db, child)!));
		assert.equal(a.upstream_artifacts.length, 1);
		assert.equal(a.upstream_artifacts[0].intent, `intent #${seqOf(t.db, survey)}`);
		assert.equal(a.upstream_artifacts[0].dir, artifactDir(t.dir, seqOf(t.db, survey)!));
		assert.deepEqual(a.upstream_artifacts[0].entries, ["endpoints.md", "src/"]);
		assert.match(a.upstream_artifacts[0].summary, /Decompiled sources/);
	} finally {
		t.cleanup();
	}
});

test("records of a prior run are leads (parent_ids with their artifacts), not evidence or duplicates of this run's records", () => {
	const t = tempDb();
	try {
		const runsRoot = join(t.dir, "opencode-security", "runs");
		const dirOf = (runId: number, id: number) => join(runsRoot, String(runId), "intents", String(seqOf(t.db, id)));
		const old = activeRun(t.db, t.dir);
		const oldFact = recordFacts(t.db, old.intentId, [{ title: "Old observation", evidence: "src/a.ts:1", confidence: "observed" }]).ids[0]!;
		completeIntent(t.db, old.intentId, { outcome: "done", summary: "Decompiled sources are in src/." });
		finalizeIntent(t.db, old.intentId, "done", {}, "system", "ok");
		mkdirSync(join(dirOf(old.run.id, old.intentId), "src"), { recursive: true });
		setRunStatus(t.db, old.run.id, "completed", "system", "done");

		const cur = activeRun(t.db, t.dir);
		const goal = listGoals(t.db, cur.run.id)[0]!.id;
		const oldLabel = `fact #${seqOf(t.db, oldFact)} \\(run #${old.run.id}\\)`;
		assert.throws(() => proveGoal(t.db, cur.run.id, goal, [oldFact], "r"), new RegExp(`evidence ${oldLabel} belongs to run #${old.run.id}.*add an intent with "${oldLabel}" in parent_ids`));
		assert.throws(() => addIntents(t.db, cur.run.id, [{ title: "x", objective: "o", done_when: "d", method: "mixed", parent_ids: [goal] }]), /is a goal/);
		assert.throws(() => addIntents(t.db, cur.run.id, [{ title: "x", objective: "o", done_when: "d", method: "mixed", parent_ids: [99999] }]), /parent: the record does not exist/);

		const { ids } = addIntents(t.db, cur.run.id, [{ title: "Re-check the old observation", objective: "o", done_when: "d", method: "mixed", parent_ids: [oldFact] }]);
		queueIntents(t.db, cur.run.id, ids);
		const child = claimNextQueued(t.db, cur.run.id)!.id;
		const a = getAssignment(t.db, child, dirOf(cur.run.id, child));
		assert.equal(a.upstream.length, 1);
		assert.equal(a.upstream[0].from_run, old.run.id);
		assert.match(a.upstream[0].note, /check it again/);
		assert.equal(a.upstream_artifacts.length, 1);
		assert.equal(a.upstream_artifacts[0].dir, dirOf(old.run.id, old.intentId), "artifacts are read from the prior run's directory");
		assert.equal(a.upstream_artifacts[0].from_run, old.run.id);

		const f1 = reportFinding(t.db, child, findingInput("Current finding")).id;
		const oldFinding = reportFinding(t.db, cur.intentId, findingInput("Another")).id;
		t.db.prepare("UPDATE nodes SET run_id = ? WHERE id = ?").run(old.run.id, oldFinding);
		assert.throws(() => setFindingState(t.db, cur.run.id, f1, { state: "duplicate", duplicate_of: oldFinding, reason: "r" }), /belongs to run #\d+; duplicate_of must name a finding of this run/);
		proveGoal(t.db, cur.run.id, goal, [f1], "re-checked");

		assert.match(renderReport(t.db, cur.run.id, { runDir: join(runsRoot, String(cur.run.id)) }), new RegExp(`Fact #${seqOf(t.db, oldFact)} \\(run #${old.run.id}\\)`));
		assert.equal(deletionPreview(t.db, old.run.id)!.laterIntents, 1);
		completeIntent(t.db, child, { outcome: "done", summary: "s" });
		deleteRun(t.db, old.run.id);
		assert.deepEqual(getAssignment(t.db, child, dirOf(cur.run.id, child)).upstream, [], "the link goes away with the prior run");
		assert.ok(getNodeRow(t.db, f1), "this run's own records stay");
	} finally {
		t.cleanup();
	}
});

function findingInput(title: string) {
	return {
		title,
		severity: "high",
		category: "idor",
		description: "d",
		impact: "i",
		evidence: "e",
		verification: { status: "confirmed", method: "source_review", summary: "s" },
		remediation: "r",
	} as never;
}

// docs/DESIGN.md §8.4: the request is read again on every turn of every worker, so a long one is cut
// where it is created, and only when the whole text can still be reached.
test("a long request is cut in get_assignment and run_overview only when its file exists", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const runDir = join(t.dir, "runs", String(run.id));
		const dir = join(runDir, "intents", "1");
		mkdirSync(dir, { recursive: true });
		const short = getAssignment(t.db, intentId, dir).run;
		assert.deepEqual(short, { id: run.id, request: "Review the admin API for access-control issues" }, "a short request stays verbatim");

		const long = `Review the admin API. ${"Details of the engagement. ".repeat(200)}END`;
		t.db.prepare("UPDATE runs SET request = ? WHERE id = ?").run(long, run.id);
		assert.equal(getAssignment(t.db, intentId, dir).run.request, long, "without the file: the whole text");
		assert.equal(runOverview(t.db, run.id, runDir).run.request, long);
		assert.equal(runOverview(t.db, run.id).run.request, long, "without a run directory: the whole text");

		writeFileSync(requestFile(runDir), long);
		for (const view of [getAssignment(t.db, intentId, dir).run, runOverview(t.db, run.id, runDir).run]) {
			assert.equal(view.request.length, REQUEST_INLINE_MAX);
			assert.ok(long.startsWith(view.request.slice(0, -1)), "the beginning of the request");
			assert.equal(view.request_truncated.total_chars, long.length);
			assert.equal(view.request_truncated.file, requestFile(runDir));
			assert.match(view.request_truncated.note, /whole text is in this file/);
		}
	} finally {
		t.cleanup();
	}
});
