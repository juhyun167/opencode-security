// Record numbers per run and kind (docs/DESIGN.md §33): how they are given, written, read back from
// tool inputs, and how an older database gets them.
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { openDb, renumberSummary } from "../src/core/db.ts";
import { idOf, intentDirName, labelOf, parseRef, resolveRef, seqOf } from "../src/core/refs.ts";
import { SCHEMA_SQL, SCHEMA_VERSION } from "../src/core/schema.ts";
import { completeIntent, createRun, defineRun, getNodeRow, recordFacts, reportFinding, setRunStatus } from "../src/core/store.ts";
import { invokeTool, PLANNER_TOOLS, type ToolContext, WORKER_TOOLS } from "../src/mcp/tools.ts";
import { activeRun, confirm, tempDb, tempDir } from "./helpers.ts";

const finding = (title: string) =>
	({
		title,
		severity: "high",
		category: "idor",
		description: "d",
		impact: "i",
		evidence: "e",
		verification: { status: "likely", method: "source_review", summary: "s" },
		remediation: "r",
	}) as never;

test("each run numbers its goals, intents, facts, and findings separately from 1", () => {
	const t = tempDb();
	try {
		const first = activeRun(t.db, t.dir);
		const facts = recordFacts(t.db, first.intentId, [
			{ title: "a", evidence: "e", confidence: "observed" },
			{ title: "b", evidence: "e", confidence: "observed" },
		]).ids;
		const f = reportFinding(t.db, first.intentId, finding("x")).id;
		assert.deepEqual(first.goalIds.map((id) => seqOf(t.db, id)), [1, 2]);
		assert.equal(seqOf(t.db, first.intentId), 1);
		assert.deepEqual(facts.map((id) => seqOf(t.db, id)), [1, 2]);
		assert.equal(seqOf(t.db, f), 1);
		assert.equal(labelOf(t.db, f), "finding #1");
		completeIntent(t.db, first.intentId, { outcome: "done", summary: "s" });
		setRunStatus(t.db, first.run.id, "completed", "system", "done");

		const second = activeRun(t.db, t.dir);
		const fact = recordFacts(t.db, second.intentId, [{ title: "c", evidence: "e", confidence: "observed" }]).ids[0]!;
		assert.equal(seqOf(t.db, second.intentId), 1, "a new run starts again from 1");
		assert.equal(seqOf(t.db, fact), 1);
		assert.notEqual(fact, facts[0], "the internal ids stay distinct");
		assert.equal(labelOf(t.db, facts[0]!, second.run.id), `fact #1 (run #${first.run.id})`, "a record of another run says which");
		assert.equal(idOf(t.db, first.run.id, "fact", 2), facts[1]);
		// Events name records by their numbers.
		const events = t.db.prepare("SELECT summary FROM run_events WHERE run_id = ? ORDER BY id").all(first.run.id) as Array<{ summary: string }>;
		assert.ok(events.some((e) => e.summary === "fact #2: b"));
		assert.ok(events.some((e) => e.summary === "finding #1 [high] x"));
	} finally {
		t.cleanup();
	}
});

test("goals defined again before any dispatch are numbered from 1 again", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "r" }).id;
		confirm(t.db, run);
		const define = (texts: string[]) =>
			defineRun(t.db, run, { scope: { targets: [{ kind: "repository", locator: t.dir }], modes: ["source_review"] }, goals: texts.map((text) => ({ text, success_criteria: "c" })) }).goal_ids;
		define(["a", "b"]);
		const again = define(["c", "d", "e"]);
		assert.deepEqual(again.map((id) => seqOf(t.db, id)), [1, 2, 3]);
	} finally {
		t.cleanup();
	}
});

test("record references: the forms accepted, and what a reference without its kind means", () => {
	assert.deepEqual(parseRef("fact #7"), { kind: "fact", seq: 7 });
	assert.deepEqual(parseRef("Finding 3"), { kind: "finding", seq: 3 });
	assert.deepEqual(parseRef("#4"), { seq: 4 });
	assert.deepEqual(parseRef(5), { seq: 5 });
	assert.deepEqual(parseRef("fact #7 (run #2)"), { kind: "fact", seq: 7, run: 2 });
	assert.deepEqual(parseRef("run #2 fact #7"), { kind: "fact", seq: 7, run: 2 });
	assert.deepEqual(parseRef("intent 3 of run 1"), { kind: "intent", seq: 3, run: 1 });
	assert.equal(parseRef("run #1 fact #7 (run #2)"), undefined, "two different runs");
	assert.equal(parseRef("F-3"), undefined);
	assert.equal(parseRef(0), undefined);

	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const fact = recordFacts(t.db, intentId, [{ title: "a", evidence: "e", confidence: "observed" }]).ids[0]!;
		const f = reportFinding(t.db, intentId, finding("x")).id;
		const opts = { runId: run.id, field: "evidence_ids[0]" };
		assert.equal(resolveRef(t.db, "fact #1", { ...opts, kinds: ["fact", "finding"] }), fact);
		assert.equal(resolveRef(t.db, 1, { ...opts, kinds: ["finding"] }), f, "a number where the field takes one kind");
		assert.equal(resolveRef(t.db, "#1", { ...opts, kinds: ["finding"] }), f);
		assert.throws(() => resolveRef(t.db, 1, { ...opts, kinds: ["fact", "finding"] }), /evidence_ids\[0\]: 1 does not say which record it is.*"fact #1"/);
		assert.throws(() => resolveRef(t.db, "goal #1", { ...opts, kinds: ["fact", "finding"] }), /goal #1 is a goal; expected fact or finding/);
		assert.throws(() => resolveRef(t.db, "fact #9", { ...opts, kinds: ["fact"] }), /there is no fact #9 in run #1/);
		assert.throws(() => resolveRef(t.db, "F-1", { ...opts, kinds: ["finding"] }), /is not a record number/);
	} finally {
		t.cleanup();
	}
});

test("the tools take and give the numbers shown, with the kind where a field takes several", () => {
	const t = tempDb();
	try {
		const first = activeRun(t.db, t.dir);
		const old = reportFinding(t.db, first.intentId, finding("Order lookup has no owner check")).id;
		completeIntent(t.db, first.intentId, { outcome: "done", summary: "s" });
		setRunStatus(t.db, first.run.id, "completed", "system", "done");
		const { run, intentId } = activeRun(t.db, t.dir);
		const planner: ToolContext = { db: t.db, role: "planner", cwd: t.dir };
		const worker: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId };
		const call = (ctx: ToolContext, name: string, args: unknown) => {
			const def = [...PLANNER_TOOLS, ...WORKER_TOOLS].find((d) => d.name === name && (ctx.role === "planner" ? PLANNER_TOOLS : WORKER_TOOLS).includes(d))!;
			const r = invokeTool(def, ctx, args);
			return { ...r, value: r.isError ? undefined : JSON.parse(r.text) };
		};

		// A worker confirms the prior run's finding by naming its run, and records its own.
		const recorded = call(worker, "record_facts", { facts: [{ title: "The lookup still has no owner check", evidence: "curl", confidence: "observed", confirms: [`finding #1 (run #${first.run.id})`] }] });
		assert.equal(recorded.isError, false, recorded.text);
		assert.deepEqual(recorded.value.ids, [1]);
		assert.match(recorded.value.notes[0], new RegExp(`finding #1 \\(run #${first.run.id}\\) belongs to run #${first.run.id}`));
		const reported = call(worker, "report_finding", finding("Order lookup has no owner check"));
		assert.equal(reported.value.id, 1, "this run's first finding");
		assert.ok(t.db.prepare("SELECT 1 FROM edges WHERE dst = ? AND rel = 'confirms'").get(old));

		// The planner reads and links them back with the same numbers.
		const node = call(planner, "get_node", { id: "finding #1" });
		assert.equal(node.value.record, "finding #1");
		assert.equal(node.value.run_id, run.id);
		assert.deepEqual(node.value.edges_in.map((e: { record: string }) => e.record), ["intent #1"]);
		assert.equal(call(planner, "list_findings", {}).value.findings[0].id, 1);
		assert.deepEqual(call(planner, "list_facts", {}).value.facts.map((f: { id: number; from_intent: number }) => [f.id, f.from_intent]), [[1, 1]]);
		assert.match(call(planner, "get_node", { id: 1 }).text, /id: 1 does not say which record it is/);
		assert.equal(call(planner, "get_node", { id: "finding #1", run_id: first.run.id }).value.title, "Order lookup has no owner check");

		const added = call(planner, "add_intents", {
			intents: [{ title: "Re-check the prior finding", objective: "o", done_when: "d", method: "mixed", goal_ids: [2], parent_ids: [`finding #1 (run #${first.run.id})`, "fact #1"] }],
		});
		assert.equal(added.isError, false, added.text);
		assert.deepEqual(added.value.ids, [2]);
		const parents = (t.db.prepare("SELECT dst FROM edges WHERE src = ? AND rel = 'derived_from' ORDER BY dst").all(idOf(t.db, run.id, "intent", 2)!) as Array<{ dst: number }>).map((r) => r.dst);
		assert.deepEqual(parents, [old, idOf(t.db, run.id, "fact", 1)]);
		assert.match(call(planner, "add_intents", { intents: [{ title: "t", objective: "o", done_when: "d", method: "mixed", parent_ids: ["3"] }] }).text, /parent_ids\[0\]: 3 does not say which record it is/);

		const proved = call(planner, "prove_goal", { goal_id: 1, evidence_ids: ["finding #1", "fact #1"], reason: "checked" });
		assert.equal(proved.isError, false, proved.text);
		assert.deepEqual(getNodeRow(t.db, idOf(t.db, run.id, "goal", 1)!)!.body.resolution.evidence_ids, [idOf(t.db, run.id, "finding", 1), idOf(t.db, run.id, "fact", 1)]);
		const goal = call(planner, "get_node", { id: "goal #1" }).value;
		assert.deepEqual(goal.body.resolution.evidence_ids, ["finding #1", "fact #1"], "a record body shows the numbers, not the internal ids");
		const overview = call(planner, "run_overview", {}).value;
		assert.deepEqual(overview.goals.map((g: { id: number }) => g.id), [1, 2]);
		assert.deepEqual(overview.intents.open.map((i: { id: number }) => i.id), [2]);
		assert.deepEqual(call(planner, "search_history", { q: "owner check" }).value.results.map((r: { record: string }) => r.record), [`finding #1 (run #${first.run.id})`]);
	} finally {
		t.cleanup();
	}
});

test("a database from before the numbers gets them, and its event log and artifact directories are kept in step", () => {
	const t = tempDir();
	try {
		const path = join(t.dir, "opencode-security", "security.db");
		mkdirSync(dirname(path), { recursive: true });
		const old = new DatabaseSync(path);
		old.exec("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO meta VALUES ('schema_version', '7');");
		old.exec(SCHEMA_SQL.replace(/\n {2}seq {8}INTEGER NOT NULL DEFAULT 0,[^\n]*/, ""));
		assert.ok(!(old.prepare("PRAGMA table_info(nodes)").all() as Array<{ name: string }>).some((c) => c.name === "seq"), "the old table has no numbers");
		old.exec(`INSERT INTO runs(id, request, status, created_at) VALUES (1, 'r1', 'completed', 'n'), (2, 'r2', 'active', 'n');
			INSERT INTO nodes(id, run_id, kind, state, title, author, created_at, updated_at) VALUES
			  (1, 1, 'goal', 'open', 'g', 'planner', 'n', 'n'), (2, 1, 'intent', 'done', 'i', 'planner', 'n', 'n'),
			  (3, 1, 'fact', 'recorded', 'f', 'worker:2', 'n', 'n'), (4, 1, 'finding', 'reported', 'x', 'worker:2', 'n', 'n'),
			  (5, 2, 'goal', 'open', 'g2', 'planner', 'n', 'n'), (6, 2, 'intent', 'running', 'i2', 'planner', 'n', 'n'),
			  (7, 2, 'fact', 'recorded', 'f2', 'worker:6', 'n', 'n'), (8, 2, 'fact', 'recorded', 'f3', 'worker:6', 'n', 'n');
			INSERT INTO run_events(run_id, at, kind, node_id, actor, summary) VALUES
			  (2, 'n', 'intent_added', 6, 'planner', 'intent #6 added: see issue #3'),
			  (2, 'n', 'record_disputed', 4, 'worker:6', 'fact #8 contradicts finding #4'),
			  (2, 'n', 'goal_state', 5, 'planner', 'goal #5 stays met without evidence #7: run #1 said so'),
			  (2, 'n', 'record_judged', 7, 'planner', 'fact #7 refuted by #8, #99: wrong'),
			  (2, 'n', 'run_status', NULL, 'user', 'run continued: by the user');`);
		old.close();

		const db = openDb(path);
		try {
			const rows = db.prepare("SELECT id, seq FROM nodes ORDER BY id").all() as Array<{ id: number; seq: number }>;
			assert.deepEqual(rows.map((r) => r.seq), [1, 1, 1, 1, 1, 1, 1, 2]);
			const events = (db.prepare("SELECT summary FROM run_events ORDER BY id").all() as Array<{ summary: string }>).map((e) => e.summary);
			assert.deepEqual(events, [
				"intent #1 added: see issue #3",
				"fact #2 contradicts finding #1",
				"goal #1 stays met without evidence fact #1: run #1 said so",
				"fact #1 refuted by fact #2, #99: wrong",
				"run continued: by the user",
			]);
			assert.equal((db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string }).value, String(SCHEMA_VERSION));
			assert.throws(() => db.exec("UPDATE nodes SET seq = 1 WHERE id = 8"), /UNIQUE/);
			// Runs from before keep their artifact directories under the internal ids; later runs use the numbers.
			assert.equal(intentDirName(db, getNodeRow(db, 6)!), "6");
			db.exec("INSERT INTO runs(id, request, status, created_at) VALUES (3, 'r3', 'active', 'n')");
			db.exec("INSERT INTO nodes(id, run_id, kind, seq, state, title, author, created_at, updated_at) VALUES (9, 3, 'intent', 1, 'open', 'i3', 'planner', 'n', 'n')");
			assert.equal(intentDirName(db, getNodeRow(db, 9)!), "1");
		} finally {
			db.close();
		}
		// Opening again changes nothing more.
		const again = openDb(path);
		assert.equal((again.prepare("SELECT summary FROM run_events ORDER BY id LIMIT 1").get() as { summary: string }).summary, "intent #1 added: see issue #3");
		again.close();
	} finally {
		t.cleanup();
	}
});

test("only the part of an event that opencode-security wrote is renumbered", () => {
	const key = (id: number) => (id === 12 ? { kind: "finding", seq: 2 } : id === 30 ? { kind: "fact", seq: 4 } : undefined);
	assert.equal(renumberSummary("finding #12 [high] Bypass via #30", key), "finding #2 [high] Bypass via #30");
	assert.equal(renumberSummary("finding #12 duplicate of #30: same as #12", key), "finding #2 duplicate of fact #4: same as #12");
	assert.equal(renumberSummary("intent #12 started", key), "finding #2 started", "the kind comes from the record");
	assert.equal(renumberSummary("policy v2 approved: 1 rule(s)", key), "policy v2 approved: 1 rule(s)");
});
