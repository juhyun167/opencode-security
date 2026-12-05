// The run's activity record (docs/DESIGN.md §30): summaries, redaction, the recorder, and closing calls
// that never returned.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ActivityRecorder, closeOpenActivity, insertActivity, redact, toolOutput, toolSummary } from "../src/core/activity.ts";
import { type Db, openDb } from "../src/core/db.ts";
import { ACTIVITY_SQL } from "../src/core/schema.ts";
import { finalizeIntent } from "../src/core/store.ts";
import { activeRun, tempDb } from "./helpers.ts";

const rows = (db: Db) => db.prepare("SELECT * FROM run_activity ORDER BY id").all() as Array<Record<string, any>>;

test("credentials that look like credentials are masked", () => {
	const cases: Array<[string, string]> = [
		["curl -H 'Authorization: Bearer abc.def.ghi' http://h/", "curl -H 'Authorization: ***' http://h/"],
		['curl -b "session_id=9f8e7d6c5b4a" http://h/', 'curl -b "session_id=***" http://h/'],
		["GET /login?user=kim&password=hunter2&next=/", "GET /login?user=kim&password=***&next=/"],
		['{"token": "s3cr3t-value", "name": "x"}', '{"token": "***", "name": "x"}'],
		["curl -u admin:letmein http://h/", "curl -u admin:*** http://h/"],
		["postgres://app:pa55@db:5432/shop", "postgres://app:***@db:5432/shop"],
		["X-Api-Key: 1234567890abcdef", "X-Api-Key: ***"],
		["header eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl end", "header ***jwt*** end"],
		["key AKIAABCDEFGHIJKLMNOP here", "key *** here"],
	];
	for (const [input, expected] of cases) assert.equal(redact(input), expected, input);
	// Ordinary text stays as it is.
	assert.equal(redact("GET /api/orders/2 returned 200 for another customer"), "GET /api/orders/2 returned 200 for another customer");
});

test("a call is summarized in one line from its input", () => {
	assert.equal(toolSummary("bash", { command: "curl -s \\\n  http://127.0.0.1:8080/api/orders/2" }), "curl -s http://127.0.0.1:8080/api/orders/2");
	assert.equal(toolSummary("read", { path: "src/app.js", offset: 40 }), "src/app.js:40");
	assert.equal(toolSummary("browser", { args: ["goto", "http://127.0.0.1:8080/login"] }), "goto http://127.0.0.1:8080/login");
	assert.equal(toolSummary("record_facts", { facts: [{ title: "Order 2 is readable" }, { title: "Ids are sequential" }] }), "2 facts: Order 2 is readable; Ids are sequential");
	assert.equal(toolSummary("security_dispatch_intents", { intent_ids: [12, 14] }), "#12, #14");
	assert.equal(toolSummary("report_finding", { severity: "high", title: "IDOR on orders" }), "high: IDOR on orders");
	assert.ok(toolSummary("bash", { command: "x".repeat(1000) }).length <= 300);
	assert.equal(toolSummary("ask_user_question", { questions: [{ question: "Confirm the scope?" }, { question: "Approve the rules?" }] }), "Confirm the scope? / Approve the rules?");
	// Output is kept for commands, not for opencode-security's own JSON answers, and always for an error.
	assert.equal(toolOutput("bash", { content: [{ type: "text", text: "HTTP/1.1 200 OK" }] }, false), "HTTP/1.1 200 OK");
	assert.equal(toolOutput("record_facts", { content: [{ type: "text", text: '{"ids":[3]}' }] }, false), null);
	assert.equal(toolOutput("record_facts", { content: [{ type: "text", text: "evidence is required" }] }, true), "evidence is required");
	assert.equal(toolOutput("read", { content: [{ type: "text", text: "a\nb\nc" }] }, false), "3 lines");
	assert.equal(toolOutput("bash", { content: [{ type: "text", text: "y".repeat(5000) }] }, false)!.length, 1200);
});

test("the recorder writes a call when it starts and updates it when it ends; rev grows with every change", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const rec = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, level: "full" });
		rec.message({ role: "user", content: "the task prompt" });
		rec.message({ role: "assistant", content: [{ type: "thinking", thinking: "hidden" }, { type: "text", text: "I will read order 2 as customer B." }, { type: "toolCall", id: "c1" }] });
		rec.toolStart("c1", "bash", { command: "curl -s -H 'Cookie: sid=abcdef123' http://127.0.0.1:8080/api/orders/2" });
		let r = rows(t.db);
		assert.equal(r.length, 2, "the worker's task prompt is not recorded");
		assert.deepEqual([r[0]!.kind, r[0]!.actor, r[0]!.detail], ["say", "worker", "I will read order 2 as customer B."]);
		assert.deepEqual([r[1]!.kind, r[1]!.tool, r[1]!.state, r[1]!.intent_id], ["tool", "bash", "running", intentId]);
		assert.match(r[1]!.summary, /Cookie: \*\*\*/);
		const revBefore = r[1]!.rev;
		rec.toolEnd("c1", "bash", { content: [{ type: "text", text: '{"id":2,"owner":"a"}' }] }, false, 412);
		r = rows(t.db);
		assert.deepEqual([r[1]!.state, r[1]!.detail, r[1]!.duration_ms], ["ok", '{"id":2,"owner":"a"}', 412]);
		assert.ok(r[1]!.rev > revBefore, "an update moves the row past what a reader has seen");
		assert.ok(r[1]!.rev > r[0]!.rev);
	} finally {
		t.cleanup();
	}
});

test("calls left open are aborted when the intent ends or the agent shuts down; levels limit what is kept", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const worker = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, level: "full" });
		worker.toolStart("c1", "bash", { command: "sleep 600" });
		finalizeIntent(t.db, intentId, "cancelled", {}, "planner", "stopped");
		assert.equal(rows(t.db)[0]!.state, "aborted");

		const planner = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "planner", level: "commands" });
		planner.ignoreUserText("kickoff prompt");
		planner.message({ role: "user", content: "kickoff prompt" });
		planner.message({ role: "assistant", content: "Planning." });
		planner.toolStart("p1", "security_add_intents", { intents: [{ title: "Check invoices" }] });
		assert.deepEqual(rows(t.db).slice(1).map((r) => [r.actor, r.kind, r.tool, r.summary]), [["planner", "tool", "add_intents", "1 intent: Check invoices"]], "commands keeps no messages");
		planner.close();
		assert.equal(rows(t.db)[1]!.state, "aborted");
		assert.equal(closeOpenActivity(t.db, run.id, null), 0);

		// Only the front session's "user" messages are the user's words; a planner round's is the task it was given.
		const round = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "planner", level: "full" });
		round.message({ role: "user", content: "[opencode-security round 1] ..." });
		assert.equal(rows(t.db).length, 2);
		const full = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "front", level: "full" });
		full.ignoreUserText("kickoff prompt");
		full.message({ role: "user", content: "kickoff prompt" });
		full.message({ role: "user", content: "Skip the payment endpoints." });
		assert.deepEqual(rows(t.db).slice(2).map((r) => [r.actor, r.detail]), [["user", "Skip the payment endpoints."]], "the kickoff prompt is not the user's words");

		const off = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "planner", level: "off" });
		off.toolStart("o1", "bash", { command: "ls" });
		off.message({ role: "assistant", content: "x" });
		assert.equal(rows(t.db).length, 3);

		// Without a run nothing is written, and a broken database never reaches the agent.
		new ActivityRecorder({ db: () => t.db, runId: () => undefined, actor: "planner", level: "full" }).toolStart("n1", "bash", { command: "ls" });
		assert.equal(rows(t.db).length, 3);
		const broken = new ActivityRecorder({ db: () => ({ prepare: () => { throw new Error("locked"); } }) as never, runId: () => run.id, actor: "planner", level: "full" });
		broken.toolStart("b1", "bash", { command: "ls" });
		broken.message({ role: "assistant", content: "x" });
	} finally {
		t.cleanup();
	}
});

test("a database from before the front session was an actor accepts it after the migration, with its rows kept", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		insertActivity(t.db, { run_id: run.id, intent_id: null, actor: "planner", kind: "say", summary: "An earlier reply." });
		// The table as schema v11 made it.
		t.db.exec("DROP INDEX idx_activity_run_rev; DROP INDEX idx_activity_run_at; DROP INDEX idx_activity_open; ALTER TABLE run_activity RENAME TO old_activity");
		t.db.exec(ACTIVITY_SQL.replace(",'front'", ""));
		t.db.exec("INSERT INTO run_activity SELECT * FROM old_activity; DROP TABLE old_activity; UPDATE meta SET value = '11' WHERE key = 'schema_version'");
		assert.throws(() => insertActivity(t.db, { run_id: run.id, intent_id: null, actor: "front", kind: "say", summary: "refused" }), /CHECK constraint failed/);
		t.db.close();
		const db = openDb(t.path);
		try {
			insertActivity(db, { run_id: run.id, intent_id: null, actor: "front", kind: "say", summary: "The review has started." });
			assert.deepEqual((db.prepare("SELECT actor, summary FROM run_activity WHERE run_id = ? ORDER BY id").all(run.id) as Array<{ actor: string; summary: string }>).map((r) => `${r.actor}: ${r.summary}`), ["planner: An earlier reply.", "front: The review has started."]);
			assert.equal((db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string }).value, "13");
		} finally {
			db.close();
		}
	} finally {
		t.cleanup();
	}
});
