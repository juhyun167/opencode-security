// Deleting a run: every table that names the run is emptied, other runs stay, and questions of
// opencode-security itself are shown whatever run they are about.
import assert from "node:assert/strict";
import { test } from "node:test";
import { bindSession, cancelSystemRequests, createRequest, getRequest, ownSessions, requestsToShow } from "../src/core/ext.ts";
import { deleteRun, deletionPreview } from "../src/core/runs.ts";
import { getRun, recordFacts, setRunStatus } from "../src/core/store.ts";
import { activeRun, tempDb } from "./helpers.ts";

test("deleteRun removes the run's records in every table, and only its own", () => {
	const t = tempDb();
	try {
		const first = activeRun(t.db, t.dir);
		bindSession(t.db, { sessionId: "ses_front", runId: first.run.id, role: "front" });
		bindSession(t.db, { sessionId: "ses_planner", runId: first.run.id, role: "planner", round: 1 });
		bindSession(t.db, { sessionId: "ses_worker", runId: first.run.id, role: "worker", intentId: first.intentId });
		recordFacts(t.db, first.intentId, [{ title: "a fact", detail: "observed", confidence: "observed", evidence: "seen in the response" } as never]);
		createRequest(t.db, { runId: first.run.id, kind: "decision", askedBy: "planner", title: "t", body: "b", payload: { options: ["a"] } });
		setRunStatus(t.db, first.run.id, "aborted", "user", "stopped");
		const second = activeRun(t.db, t.dir);
		bindSession(t.db, { sessionId: "ses_worker2", runId: second.run.id, role: "worker", intentId: second.intentId });

		assert.deepEqual(ownSessions(t.db, first.run.id).sort(), ["ses_planner", "ses_worker"], "the front session is the user's and is not listed");
		const preview = deletionPreview(t.db, first.run.id)!;
		assert.equal(preview.facts, 1);
		const deleted = deleteRun(t.db, first.run.id);
		assert.equal(deleted.intents, preview.intents);

		const tables = (t.db.prepare("SELECT m.name FROM sqlite_master m JOIN pragma_table_info(m.name) c ON c.name = 'run_id' WHERE m.type = 'table'").all() as Array<{ name: string }>).map((r) => r.name);
		assert.ok(tables.includes("session_bindings") && tables.includes("user_requests") && tables.includes("nodes"));
		for (const table of tables) {
			const left = (t.db.prepare(`SELECT COUNT(*) c FROM "${table}" WHERE run_id = ?`).get(first.run.id) as { c: number }).c;
			assert.equal(left, 0, `${table} keeps rows of the deleted run`);
		}
		assert.equal(getRun(t.db, first.run.id), undefined);
		assert.ok(getRun(t.db, second.run.id));
		assert.deepEqual(ownSessions(t.db, second.run.id), ["ses_worker2"]);
		assert.throws(() => deleteRun(t.db, first.run.id), /does not exist/);
	} finally {
		t.cleanup();
	}
});

test("a terminal shows the live run's requests and opencode-security's own questions about any run", () => {
	const t = tempDb();
	try {
		const ended = activeRun(t.db, t.dir);
		const stale = createRequest(t.db, { runId: ended.run.id, kind: "decision", askedBy: "planner", title: "old", body: "", payload: { options: ["a"] } });
		setRunStatus(t.db, ended.run.id, "aborted", "user", "stopped");
		const live = activeRun(t.db, t.dir);
		const own = createRequest(t.db, { runId: live.run.id, kind: "decision", askedBy: "planner", title: "live", body: "", payload: { options: ["a"] } });
		const del = createRequest(t.db, { runId: ended.run.id, kind: "decision", askedBy: "system", title: "Delete run?", body: "", payload: { options: ["Keep", "Delete"], applied: 1 } });
		assert.deepEqual(requestsToShow(t.db, live.run.id).map((r) => r.id), [own.id, del.id]);
		assert.deepEqual(requestsToShow(t.db, undefined).map((r) => r.id), [del.id], "without a live run only the system's question is shown");
		cancelSystemRequests(t.db, "restarted");
		assert.equal(getRequest(t.db, del.id)!.state, "cancelled");
		assert.equal(getRequest(t.db, stale.id)!.state, "pending");
		assert.deepEqual(requestsToShow(t.db, live.run.id).map((r) => r.id), [own.id]);
	} finally {
		t.cleanup();
	}
});
