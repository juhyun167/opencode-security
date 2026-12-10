// The web UI's question window: requests that wait for the user, as the page shows them, and the
// page's answers, recorded once and in the form each kind of request takes.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { answerAsk, askTitle, setRequestAutoAt, shownAsks } from "../src/core/asks.ts";
import { answerRequest, cancelRequest, createRequest, getRequest } from "../src/core/ext.ts";
import { createRun } from "../src/core/store.ts";
import { draftPolicyRequest } from "../src/engine/approval.ts";
import { checkQuestion, waitAnswer, waitQuestion } from "../src/engine/login.ts";
import { WebServer } from "../src/web/server.ts";
import { approvePolicy, tempDb } from "./helpers.ts";

const ASSETS = join(import.meta.dirname, "..", "dist", "web");
const built = existsSync(join(ASSETS, "manifest.json")) ? false : "the page is not built (node scripts/build-web.mjs)";

function call(port: number, path: string, opts: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<{ status: number; json: any }> {
	return new Promise((resolve, reject) => {
		const req = request({ host: "127.0.0.1", port, path, method: opts.method ?? "GET", headers: { host: `127.0.0.1:${port}`, ...opts.headers } }, (res) => {
			let body = "";
			res.on("data", (d) => (body += d));
			res.on("end", () => {
				let json: any;
				try {
					json = JSON.parse(body);
				} catch {
					json = undefined;
				}
				resolve({ status: res.statusCode ?? 0, json });
			});
		});
		req.on("error", reject);
		req.end(opts.body);
	});
}

test("a question of the planner is shown with a typed answer as the way out, and answered once", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		const req = createRequest(t.db, {
			runId: run.id,
			kind: "decision",
			askedBy: "planner",
			title: "Abandon goal 2?",
			body: "b",
			payload: { question: "Abandon goal 2, or try the search through the browser?", options: ["Abandon goal 2", "Keep it"], descriptions: ["Nothing reaches it", ""] },
		});
		const [ask] = shownAsks(t.db);
		assert.ok(ask);
		assert.deepEqual([ask.who, ask.run_id, ask.title, ask.state, ask.stack], ["The planner", run.id, "Abandon goal 2, or try the search through the browser?", "pending", true]);
		assert.deepEqual(ask.choices, [{ label: "Abandon goal 2", description: "Nothing reaches it" }, { label: "Keep it" }, { label: "Something else…", tone: "quiet" }]);
		assert.deepEqual(ask.feedback, { choice: 2, prompt: "Your answer:", required: true });

		assert.throws(() => answerAsk(t.db, ask.id, { choice: 3 }), /not one of/);
		assert.throws(() => answerAsk(t.db, ask.id, { choice: 2, feedback: " " }), /needs its text/);
		assert.equal(answerAsk(t.db, ask.id, { choice: 2, feedback: " only the staging host " }), true);
		const done = getRequest(t.db, req.id)!;
		assert.deepEqual([done.state, done.via, done.answer], ["answered", "web", { choice: "only the staging host", typed: true }]);
		assert.equal(answerAsk(t.db, ask.id, { choice: 0 }), false, "answered once");
		// Shown a moment longer, so a page that had it open can say how it was answered.
		const after = shownAsks(t.db)[0]!;
		assert.deepEqual([after.id, after.state, after.via, after.answer], [ask.id, "answered", "web", { label: "only the staging host" }]);
	} finally {
		t.cleanup();
	}
});

test("a request of several questions is shown one question at a time, and recorded with the last", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		const questions = [
			{ question: "Confirm this scope?", header: "Scope", options: [{ label: "Confirm" }, { label: "Change it" }] },
			{ question: "Include the mobile API?", header: "Mobile", options: [{ label: "Yes" }, { label: "No" }], multiple: true },
		];
		const req = createRequest(t.db, { runId: run.id, kind: "questions", askedBy: "front", title: "Scope / Mobile", body: "b", payload: { questions, applied: 1 } });
		const first = shownAsks(t.db)[0]!;
		assert.deepEqual([first.who, first.title, first.step], ["Scope", "Confirm this scope?", [1, 2]]);
		assert.equal(answerAsk(t.db, first.id, { choice: 0 }), true);
		assert.equal(getRequest(t.db, req.id)!.state, "pending", "not before the last question");
		assert.equal(answerAsk(t.db, first.id, { choice: 1 }), false, "that question was answered already");

		const second = shownAsks(t.db)[0]!;
		assert.notEqual(second.id, first.id, "another question: the window opens it anew");
		assert.deepEqual([second.title, second.step], ["Include the mobile API?", [2, 2]]);
		assert.match(second.note ?? "", /More than one may apply/);
		assert.equal(answerAsk(t.db, second.id, { choice: 2, feedback: "Yes, read-only" }), true);
		const done = getRequest(t.db, req.id)!;
		assert.deepEqual([done.state, done.via, done.answer], ["answered", "web", { answers: [["Confirm"], ["Yes, read-only"]] }]);
	} finally {
		t.cleanup();
	}
});

test("rules to approve show what changes, and the page's answer approves or rejects with what should change", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		approvePolicy(t.db, run.id);
		const req = draftPolicyRequest(t.db, run, { rules: [{ effect: "allow", action: "net.connect", host: "localhost", ports: "9090" }], reason: "the admin port" }, "planner");
		const ask = shownAsks(t.db)[0]!;
		assert.deepEqual([ask.who, ask.title, ask.lead, ask.text], ["Rules of engagement", "Approve policy version 2?", "the admin port", undefined]);
		assert.deepEqual(
			ask.rules!.map((r) => [r.change, r.ports]),
			[
				["added", "9090"],
				["removed", "8080"],
			],
		);
		assert.equal(ask.all_rules!.length, 1);
		assert.deepEqual(ask.choices, [{ label: "Approve" }, { label: "Reject" }]);
		assert.deepEqual(ask.feedback, { choice: 1, prompt: "What should change in the policy? (optional)", required: false });
		assert.equal(answerAsk(t.db, ask.id, { choice: 1, feedback: "keep 8080" }), true);
		assert.deepEqual(getRequest(t.db, req.id)!.answer, { approved: false, feedback: "keep 8080" });
		assert.deepEqual(shownAsks(t.db)[0]!.answer, { label: "Reject" });
	} finally {
		t.cleanup();
	}
});

test("opencode-security's own questions show the buttons' words and answer with the options asked", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		const options = ["Stop and keep the run (partial report)", "Stop and delete the run", "Cancel (keep running)"];
		const req = createRequest(t.db, {
			runId: run.id,
			kind: "decision",
			askedBy: "system",
			title: "Stop?",
			body: "b",
			payload: { options, applied: 1, web: { title: "Stop run 1?", text: "", labels: ["Stop and keep", "Stop and delete", "Keep running"], danger: [1] } },
		});
		const ask = shownAsks(t.db)[0]!;
		assert.deepEqual([ask.who, ask.title, ask.stack, ask.feedback], ["opencode-security", "Stop run 1?", false, undefined]);
		assert.deepEqual(ask.choices, [{ label: "Stop and keep" }, { label: "Stop and delete", tone: "danger" }, { label: "Keep running" }]);
		assert.equal(answerAsk(t.db, ask.id, { choice: 1 }), true);
		assert.deepEqual(getRequest(t.db, req.id)!.answer, { choice: "Stop and delete the run" });
		assert.deepEqual(shownAsks(t.db)[0]!.answer, { label: "Stop and delete" });

		// The login window's question: a problem is typed, and its text is what the window is told.
		const q = waitQuestion({ name: "alice", url: "https://app.test/login", reason: "alice's account" }, "logins/alice.json", 15);
		const step = createRequest(t.db, { runId: run.id, kind: "decision", askedBy: "system", title: q.title, body: q.body, payload: { question: q.body, options: q.options, descriptions: q.descriptions, web: q.web, applied: 1 } });
		const login = shownAsks(t.db).find((a) => a.state === "pending")!;
		assert.deepEqual(login.choices.map((c) => c.label), ["Done", "Cancel", "Report a problem…"]);
		assert.equal(answerAsk(t.db, login.id, { choice: 2, feedback: "the site answered 429" }), true);
		assert.deepEqual(waitAnswer(getRequest(t.db, step.id)), { message: "the site answered 429" });
		assert.equal(checkQuestion({ name: "alice", url: "u", reason: "r" }, "f", { url: "https://app.test/inbox", passed: false, final_url: "", title: "" } as never).web.labels!.length, 3);
	} finally {
		t.cleanup();
	}
});

test("settled requests leave the window: answered elsewhere it says where, cancelled it is gone; auto mode's time is shown", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		const a = createRequest(t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "a", body: "b", payload: { question: "Which one?", options: ["A", "B"] } });
		const b = createRequest(t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "b", body: "b", payload: { question: "Which other?", options: ["A", "B"] } });
		const at = new Date(Date.now() + 30_000).toISOString();
		setRequestAutoAt(t.db, getRequest(t.db, a.id)!, at);
		assert.equal(shownAsks(t.db)[0]!.auto_at, at);
		assert.ok(answerRequest(t.db, a.id, { choice: "B", reason: "the user asked for B" }, "auto"));
		cancelRequest(t.db, b.id, "gone");
		const shown = shownAsks(t.db);
		assert.equal(shown.length, 1);
		assert.deepEqual([shown[0]!.state, shown[0]!.via, shown[0]!.answer, shown[0]!.auto_at], ["answered", "auto", { label: "B", reason: "the user asked for B" }, undefined]);
		assert.equal(answerAsk(t.db, shown[0]!.id, { choice: 0 }), false);
	} finally {
		t.cleanup();
	}
});

test("a long question becomes a title and a paragraph", () => {
	assert.deepEqual(askTitle("Include the billing service?", "x"), { title: "Include the billing service?", text: "" });
	const long = `Abandon goal 2, or try the search through the browser? ${"The search form needs a session that the workers do not have. ".repeat(2)}`.trim();
	assert.deepEqual(askTitle(long, "x"), { title: "Abandon goal 2, or try the search through the browser?", lead: long.slice(55), text: "" });
	assert.deepEqual(askTitle("Which one?\n- a\n- b", "The planner asks"), { title: "The planner asks", text: "Which one?\n- a\n- b" });
});

test("the page answers through the server, from its own origin only", { skip: built }, async () => {
	const t = tempDb();
	const server = new WebServer({ cwd: t.dir, dbPath: t.path, assetsDir: ASSETS, version: "test" });
	const port = await server.start();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		const req = createRequest(t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "t", body: "b", payload: { question: "Which one?", options: ["A", "B"] } });
		const shown = (await call(port, "/api/asks")).json.asks as Array<{ id: number; title: string }>;
		assert.deepEqual(shown.map((a) => a.title), ["Which one?"]);
		const id = shown[0]!.id;
		const origin = `http://127.0.0.1:${port}`;
		const json = { "content-type": "application/json", origin };
		const post = (n: number, body: unknown, headers: Record<string, string> = json) => call(port, `/api/asks/${n}/answer`, { method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body) });
		assert.equal((await post(id, { choice: 0 }, { "content-type": "application/json" })).status, 403, "no Origin: not the page");
		assert.equal((await post(id, { choice: 0 }, { ...json, origin: "http://evil.test" })).status, 403, "another page");
		assert.equal((await post(id, { choice: 0 }, { origin, "content-type": "text/plain" })).status, 415, "a form of another site cannot send JSON");
		assert.equal((await post(id, "{")).status, 400);
		assert.equal((await post(id, { choice: 5 })).status, 400, "not one of the choices");
		assert.equal((await post(id, { choice: "0" })).status, 400);
		assert.equal((await post(999_990, { choice: 0 })).status, 404);
		assert.equal(getRequest(t.db, req.id)!.state, "pending", "nothing refused was recorded");
		assert.equal((await post(id, { choice: 1 })).status, 200);
		assert.deepEqual([getRequest(t.db, req.id)!.answer, getRequest(t.db, req.id)!.via], [{ choice: "B" }, "web"]);
		assert.equal((await post(id, { choice: 0 })).status, 409, "answered once");
		assert.equal((await call(port, "/api/meta", { method: "POST" })).status, 405, "nothing else is written");
	} finally {
		await server.stop();
		t.cleanup();
	}
});
