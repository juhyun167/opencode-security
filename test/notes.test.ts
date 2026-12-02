import assert from "node:assert/strict";
import { test } from "node:test";
import { openDb } from "../src/core/db.ts";
import { addNote, beginRound, HINT_MAX_CHARS, listNotes, MAX_ACTIVE_NOTES, NOTE_MAX_CHARS, renderNotes, retireNote } from "../src/core/ext.ts";
import { createRun } from "../src/core/store.ts";
import { tempDb } from "./helpers.ts";

test("hints and notes are shown apart, each under its own name, and a note names its round", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		addNote(t.db, run.id, "hint", "user", "Look at the admin API first");
		beginRound(t.db, run.id, {});
		addNote(t.db, run.id, "note", "planner", "Skipped the export endpoint: out of scope");
		beginRound(t.db, run.id, {});
		assert.deepEqual(listNotes(t.db, run.id).map((n) => [n.kind, n.round]), [["hint", null], ["note", 1]]);
		const text = renderNotes(t.db, run.id);
		assert.match(text, /User directions[^\n]*only the user withdraws them[^\n]*\n- hint #1 \([^)]*\): Look at the admin API/);
		assert.match(text, /Notes of earlier rounds \(this is round 2\), 1 of 12 in use\. They are planning judgments, not evidence[^\n]*follow the records[^\n]*\n- note #2 \(round 1\): Skipped the export endpoint/);
		assert.doesNotMatch(text, /[Dd]ecision|do not reopen/);
		assert.throws(() => t.db.prepare("INSERT INTO run_notes(run_id, kind, author, text, created_at) VALUES (?, 'decision', 'planner', 'x', 'now')").run(run.id));
	} finally {
		t.cleanup();
	}
});

test("only the user withdraws a hint, and only the planner retires a note", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		const hint = addNote(t.db, run.id, "hint", "user", "Leave the billing service out");
		const note = addNote(t.db, run.id, "note", "planner", "Waiting for the policy answer");
		assert.throws(() => retireNote(t.db, run.id, hint, "note", "planner"), /is a hint, a direction of the user: only the user withdraws it/);
		assert.throws(() => retireNote(t.db, run.id, note, "hint", "user"), /is a note of the planner/);
		assert.deepEqual(listNotes(t.db, run.id).map((n) => n.id), [hint, note], "both are still active");
		assert.equal(retireNote(t.db, run.id, hint, "hint", "user", "the user changed their mind").text, "Leave the billing service out");
		retireNote(t.db, run.id, note, "note", "planner");
		assert.deepEqual(listNotes(t.db, run.id), []);
		assert.throws(() => retireNote(t.db, run.id, note, "note", "planner"), /not an active note/);
		assert.throws(() => retireNote(t.db, run.id, 99, "note", "planner"), /not an active note/);
		const events = (t.db.prepare("SELECT kind, summary FROM run_events WHERE run_id = ? AND kind LIKE '%retired' ORDER BY id").all(run.id) as Array<{ kind: string; summary: string }>).map((e) => `${e.kind}: ${e.summary}`);
		assert.deepEqual(events, [`hint_retired: hint #${hint} retired: the user changed their mind`, `note_retired: note #${note} retired`]);
	} finally {
		t.cleanup();
	}
});

test("a note is short and their number is limited; too long a text is refused, not cut", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		assert.throws(() => addNote(t.db, run.id, "note", "planner", "x".repeat(NOTE_MAX_CHARS + 1)), /has 501 characters; at most 500 are stored/);
		assert.throws(() => addNote(t.db, run.id, "hint", "user", "x".repeat(HINT_MAX_CHARS + 1)), /at most 2000/);
		addNote(t.db, run.id, "hint", "user", "x".repeat(HINT_MAX_CHARS));
		const ids = Array.from({ length: MAX_ACTIVE_NOTES }, (_, i) => addNote(t.db, run.id, "note", "planner", `judgment ${i + 1}`));
		assert.throws(() => addNote(t.db, run.id, "note", "planner", "one more"), /12 notes are active, which is the limit[^]*retire_note_ids/);
		// Hints are not counted and not limited.
		addNote(t.db, run.id, "hint", "user", "another direction");
		retireNote(t.db, run.id, ids[0]!, "note", "planner");
		addNote(t.db, run.id, "note", "planner", "one more");
		assert.equal(listNotes(t.db, run.id).filter((n) => n.kind === "note").length, MAX_ACTIVE_NOTES);
	} finally {
		t.cleanup();
	}
});

test("v11 turns the decision notes of an older database into notes, keeping their ids, and renames pi_session_id", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		// The run_notes table as schema v10 made it.
		t.db.exec(`DROP TABLE run_notes;
CREATE TABLE run_notes (
  id         INTEGER PRIMARY KEY,
  run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('hint','decision')),
  author     TEXT NOT NULL,
  text       TEXT NOT NULL,
  state      TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','retired')),
  created_at TEXT NOT NULL
);
CREATE INDEX idx_notes_run ON run_notes(run_id, state);`);
		const add = t.db.prepare("INSERT INTO run_notes(id, run_id, kind, author, text, state, created_at) VALUES (?, ?, ?, ?, ?, ?, '2025-01-01T00:00:00Z')");
		add.run(3, run.id, "hint", "user", "a direction", "active");
		add.run(7, run.id, "decision", "planner", "a decision", "active");
		add.run(9, run.id, "decision", "planner", "an old decision", "retired");
		t.db.exec("ALTER TABLE runs RENAME COLUMN front_session_id TO pi_session_id");
		t.db.prepare("UPDATE meta SET value = '10' WHERE key = 'schema_version'").run();
		t.db.close();

		const db = openDb(t.path);
		try {
			const rows = db.prepare("SELECT id, kind, state, round FROM run_notes ORDER BY id").all() as Array<{ id: number; kind: string; state: string; round: number | null }>;
			assert.deepEqual(rows.map((r) => ({ ...r })), [
				{ id: 3, kind: "hint", state: "active", round: null },
				{ id: 7, kind: "note", state: "active", round: null },
				{ id: 9, kind: "note", state: "retired", round: null },
			]);
			assert.match(renderNotes(db, run.id), /- note #7 \(an earlier round\): a decision/);
			// The front session's column has the name of opencode's session, and keeps its value.
			assert.equal((db.prepare("SELECT front_session_id s FROM runs WHERE id = ?").get(run.id) as { s: string }).s, "s1");
			assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_notes_run'").get());
			assert.ok(!db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'run_notes_v10'").get());
			assert.equal((db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string }).value, "11");
			// The ids continue after the migrated ones.
			assert.equal(addNote(db, run.id, "note", "planner", "next"), 10);
		} finally {
			db.close();
		}
	} finally {
		t.cleanup();
	}
});
