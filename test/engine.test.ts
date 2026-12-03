// The engine against a fake host: rounds, the worker pump, pause and resume, stall, and the end of a run.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { DEFAULT_CONFIG, type SecurityConfig } from "../src/config.ts";
import { frontSession, getRequest, listNotes, liveBinding, pendingRequests, answerRequest } from "../src/core/ext.ts";
import { insertActivity } from "../src/core/activity.ts";
import { runOverview } from "../src/core/overview.ts";
import { runModels, runUsage, usageShares } from "../src/core/runs.ts";
import { runStatus } from "../src/web/api.ts";
import { addIntents, completeIntent, defineRun, getRun, intentCounts, isPaused, listGoals, listIntents, proveGoal, recordFacts } from "../src/core/store.ts";
import { Engine, type EngineHost, type SidecarBinding } from "../src/engine/engine.ts";
import { accessOf, callTool, SECURITY_TOOLS, toolsFor, type CallContext } from "../src/tools/registry.ts";
import { getBinding } from "../src/core/ext.ts";
import { confirm, tempDb } from "./helpers.ts";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup(overrides: Partial<SecurityConfig> = {}, failedRoundRetryMs = 20) {
	const t = tempDb();
	const sessions: Array<{ id: string; role: string; title: string; model?: unknown; prompts: string[]; interrupted: number }> = [];
	const front: string[] = [];
	const sidecars: SidecarBinding[] = [];
	const released: string[] = [];
	const host: EngineHost = {
		createSession: async (input) => {
			const id = `ses_${sessions.length + 1}`;
			sessions.push({ id, role: input.role, title: input.title, model: input.model, prompts: [], interrupted: 0 });
			return id;
		},
		prompt: async (id, text) => {
			sessions.find((s) => s.id === id)!.prompts.push(text);
		},
		interrupt: async (id) => {
			const s = sessions.find((x) => x.id === id);
			if (s) s.interrupted++;
		},
		notifyFront: async (_id, text) => {
			front.push(text);
		},
		frontModel: async () => ({ providerID: "anthropic", id: "claude-haiku-5-5" }),
		startSidecar: async (b) => {
			sidecars.push(b);
			return undefined;
		},
		stopSidecar: () => {},
		releaseFront: (id) => released.push(id),
	};
	const config = { ...DEFAULT_CONFIG, wakeDebounceMs: 0, maxWorkers: 2, ...overrides };
	const engine = new Engine({ cwd: t.dir, db: () => t.db, host, config: () => config, failedRoundRetryMs });
	const call = (sessionId: string, name: string, args: unknown, ask?: CallContext["ask"]) => {
		const binding = getBinding(t.db, sessionId)!;
		const tool = SECURITY_TOOLS.find((x) => x.name === name)!;
		return callTool(tool, { db: t.db, role: binding.role === "worker" ? "worker" : "planner", cwd: t.dir, dataDir: join(t.dir, "opencode-security"), ...(binding.intent_id ? { intentId: binding.intent_id } : {}), binding, engine, ask: ask ?? (async (r) => r) }, args);
	};
	return { t, engine, sessions, front, sidecars, released, call, config };
}

async function scoped(s: ReturnType<typeof setup>) {
	const { run, kickoff } = await s.engine.startRun({ request: "Review the admin API", frontSessionId: "front", sandbox: { enforced: true } });
	assert.match(kickoff, /security_ask_user/);
	confirm(s.t.db, run.id);
	defineRun(s.t.db, run.id, { scope: { targets: [{ kind: "repository", locator: s.t.dir }], modes: ["source_review"] }, goals: [{ text: "Authorization", success_criteria: "each endpoint reviewed" }] });
	s.engine.onDefined();
	await sleep(30);
	return run;
}

test("a run: first round, workers up to the limit, the next round is told what they recorded, and the last goal ends the run", async () => {
	const s = setup();
	try {
		const run = await scoped(s);
		assert.equal(s.sidecars[0]!.sessionId, "front", "the front session's commands get a sandbox host");
		const round1 = s.sessions[0]!;
		assert.equal(round1.role, "planner");
		assert.deepEqual(round1.model, { providerID: "anthropic", id: "claude-haiku-5-5" }, "the model is always named");
		assert.match(round1.prompts[0]!, /\[opencode-security round 1\]/);
		assert.match(round1.prompts[0]!, /The run is active/);
		assert.equal(accessOf(s.t.db, getBinding(s.t.db, round1.id)!), "planner");

		// the planner creates three intents and dispatches them: two start, one waits
		const goal = listGoals(s.t.db, run.id)[0]!;
		const added = JSON.parse(await s.call(round1.id, "add_intents", { intents: [1, 2, 3].map((n) => ({ title: `Check handler ${n}`, objective: `Trace the check in handler number ${n}`, done_when: "recorded", method: "source_review", goal_ids: [goal.seq] })) }));
		const dispatched = JSON.parse(await s.call(round1.id, "dispatch_intents", { intent_ids: added.ids }));
		assert.deepEqual(dispatched.started, [1, 2]);
		assert.deepEqual(dispatched.queued_waiting, [3]);
		const workers = s.sessions.filter((x) => x.role === "worker");
		assert.equal(workers.length, 2);
		assert.match(workers[0]!.prompts[0]!, /intent #1/);
		await s.engine.onSessionEnd(round1.id);
		assert.equal(liveBinding(s.t.db, round1.id), undefined, "a finished round's session serves no more calls");
		await assert.rejects(s.call(round1.id, "add_note", { text: "late call" }), /has ended/);

		// a worker records and completes; the queued intent starts and a new round is told
		const w1 = workers[0]!;
		assert.match(await s.call(w1.id, "get_assignment", {}), /Check handler 1/);
		const fact = JSON.parse(await s.call(w1.id, "record_facts", { facts: [{ title: "Handler 1 checks the tenant", evidence: "src/a.js:10", confidence: "observed" }] }));
		await s.call(w1.id, "complete_intent", { outcome: "done", summary: "Checked handler 1.", leads: [{ title: "Handler 9 may skip the check", evidence: "src/b.js:3" }] });
		await s.engine.onSessionEnd(w1.id);
		await sleep(30);
		assert.equal(s.sessions.filter((x) => x.role === "worker").length, 3, "the queued intent took the free slot");
		const round2 = s.sessions.filter((x) => x.role === "planner")[1]!;
		assert.match(round2.prompts[0]!, /intent #1 "Check handler 1" -> done/);
		assert.match(round2.prompts[0]!, /Started from queue: intent #3/);
		assert.match(round2.prompts[0]!, /intent #1 L1: Handler 9 may skip the check/);

		// notes and dismissed leads reach later rounds; the worker tools are not the planner's
		await s.call(round2.id, "add_note", { text: "Handler 9 is out of scope per the user." });
		// a hint is the user's: the front session records and withdraws it, the planner cannot retire it
		const hint = JSON.parse(await s.call("front", "add_hint", { text: "Leave handler 9 out." })).hint_id as number;
		await assert.rejects(s.call(round2.id, "add_note", { text: "Done with that.", retire_note_ids: [hint] }), /is a hint, a direction of the user/);
		assert.deepEqual(listNotes(s.t.db, run.id).map((n) => n.kind), ["note", "hint"], "the refused call changed nothing");
		await assert.rejects(s.call(round2.id, "retire_hint", { hint_id: hint, reason: "done" }), /not available/);
		assert.ok(toolsFor("front:attending").some((x) => x.name === "retire_hint") && !toolsFor("planner").some((x) => x.name === "retire_hint"));
		assert.equal(JSON.parse(await s.call("front", "retire_hint", { hint_id: hint, reason: "the user wants handler 9 reviewed after all" })).retired, hint);
		assert.deepEqual(listNotes(s.t.db, run.id).map((n) => n.kind), ["note"]);
		await s.call(round2.id, "dismiss_lead", { intent_id: 1, lead: 1, reason: "out of scope" });
		await assert.rejects(s.call(round2.id, "record_facts", { facts: [] }), /not available/);
		assert.ok(!toolsFor("worker").some((x) => x.name === "dispatch_intents"));

		// the last goal is proved: the run completes, workers are stopped, the report is written, the front is told
		proveGoal(s.t.db, run.id, goal.id, [s.t.db.prepare("SELECT id FROM nodes WHERE kind = 'fact'").get()!.id as number], "covered");
		assert.equal(fact.ids[0], 1);
		await s.engine.checkCompletion();
		assert.equal(getRun(s.t.db, run.id)!.status, "completed");
		assert.ok(existsSync(join(s.t.dir, ".opencode-security", "runs", String(run.id), "report.md")));
		assert.ok(s.sessions.filter((x) => x.role === "worker").slice(1).every((x) => x.interrupted === 1), "running workers are stopped");
		assert.match(s.front.at(-1)!, /is completed/);
		assert.deepEqual(s.released, ["front"]);
		assert.equal(intentCounts(s.t.db, run.id).running, 0);
	} finally {
		s.t.cleanup();
	}
});

test("pause holds the workers and the round; resume continues them in their sessions and tells the planner", async () => {
	const s = setup();
	try {
		const run = await scoped(s);
		const round1 = s.sessions[0]!;
		const added = JSON.parse(await s.call(round1.id, "add_intents", { intents: [{ title: "Survey", objective: "Map the handlers", done_when: "mapped", method: "source_review" }] }));
		await s.call(round1.id, "dispatch_intents", { intent_ids: added.ids });
		await s.engine.onSessionEnd(round1.id);
		const worker = s.sessions.find((x) => x.role === "worker")!;
		const paused = await s.engine.pause("user", "by the user");
		assert.deepEqual(paused, { runId: run.id, running: 1 });
		assert.equal(worker.interrupted, 1);
		assert.ok(isPaused(getRun(s.t.db, run.id)));
		await s.engine.onSessionInterrupted(worker.id);
		assert.equal(listIntents(s.t.db, run.id)[0]!.state, "queued", "a held intent waits; it did not fail");
		s.engine.trigger({ notice: "ignored while paused" });
		await sleep(30);
		assert.equal(s.sessions.filter((x) => x.role === "planner").length, 1, "no round starts while the run is paused");

		assert.match(await s.engine.resume("front", "go on"), /resumed/);
		await sleep(30);
		assert.equal(listIntents(s.t.db, run.id)[0]!.state, "running");
		assert.match(worker.prompts.at(-1)!, /paused the review run and has resumed it/);
		assert.equal(s.sessions.filter((x) => x.role === "worker").length, 1, "the worker continues in its session");
		const round2 = s.sessions.filter((x) => x.role === "planner")[1]!;
		assert.match(round2.prompts[0]!, /held, not failed/);
		// what the user says with resume is kept as a direction: later rounds read it too
		assert.match(round2.prompts[0]!, /The user gave a direction with it \(hint #1\): go on/);
		assert.deepEqual(listNotes(s.t.db, run.id).map((n) => [n.kind, n.text]), [["hint", "go on"]]);
		assert.deepEqual(runOverview(s.t.db, run.id).user_hints, [{ id: 1, text: "go on" }], "the front session finds the hint's number in the run state");
	} finally {
		s.t.cleanup();
	}
});

test("a model API failure pauses the run; without that setting the worker's intent fails and the planner is told", async () => {
	for (const pauseOnProviderError of [true, false]) {
		const s = setup({ pauseOnProviderError });
		try {
			const run = await scoped(s);
			const round1 = s.sessions[0]!;
			const added = JSON.parse(await s.call(round1.id, "add_intents", { intents: [{ title: "Survey", objective: "Map the handlers", done_when: "mapped", method: "source_review" }] }));
			await s.call(round1.id, "dispatch_intents", { intent_ids: added.ids });
			await s.engine.onSessionEnd(round1.id);
			const worker = s.sessions.find((x) => x.role === "worker")!;
			await s.engine.onSessionFailed(worker.id, "overloaded_error");
			await sleep(30);
			const intent = listIntents(s.t.db, run.id)[0]!;
			if (pauseOnProviderError) {
				assert.ok(isPaused(getRun(s.t.db, run.id)));
				assert.equal(intent.state, "queued");
				assert.match(s.front.at(-1)!, /paused: the model API failed/);
			} else {
				assert.equal(intent.state, "failed");
				assert.match(s.sessions.filter((x) => x.role === "planner")[1]!.prompts[0]!, /Failure cause: model_error/);
			}
		} finally {
			s.t.cleanup();
		}
	}
});

test("goals open and nothing in progress: the round runs again with the rule, then the user is told", async () => {
	const s = setup();
	try {
		const run = await scoped(s);
		await s.engine.onSessionEnd(s.sessions[0]!.id);
		await sleep(30);
		assert.match(s.sessions[1]!.prompts[0]!, /no queued or running intents/);
		await s.engine.onSessionEnd(s.sessions[1]!.id);
		await sleep(30);
		await s.engine.onSessionEnd(s.sessions[2]!.id);
		await sleep(30);
		assert.equal(s.sessions.length, 3);
		assert.equal(getRun(s.t.db, run.id)!.status, "needs_attention");
		assert.match(s.front.at(-1)!, /needs the user's attention/);
	} finally {
		s.t.cleanup();
	}
});

test("the planner's questions do not wait: the answer is told in a later round, and a goal is abandoned only with the user's consent", async () => {
	const s = setup();
	try {
		const run = await scoped(s);
		const round1 = s.sessions[0]!;
		const asked = JSON.parse(await s.call(round1.id, "request_user_decision", { question: "No direction remains for the goal. Abandon it?", options: [{ label: "Abandon the goal" }, { label: "Keep trying" }], goal_ids: [1] }));
		assert.equal(asked.pending, true);
		assert.match(s.front.at(-1)!, /security_present_request with request_id/);
		await assert.rejects(s.call(round1.id, "abandon_goal", { goal_id: 1, reason: "no direction", request_id: asked.request_id }), /is pending/);
		await s.engine.onSessionEnd(round1.id);
		await sleep(30);
		assert.equal(s.sessions.length, 1, "a pending question is not a stall");
		assert.equal(pendingRequests(s.t.db, run.id).length, 1);

		answerRequest(s.t.db, asked.request_id, { choice: "Abandon the goal" }, "cli");
		s.engine.applyAnswers();
		await sleep(30);
		const round2 = s.sessions[1]!;
		assert.match(round2.prompts[0]!, /The user answered your request #1/);
		await s.call(round2.id, "abandon_goal", { goal_id: 1, reason: "no direction", request_id: asked.request_id });
		await s.engine.checkCompletion();
		assert.equal(getRun(s.t.db, run.id)!.status, "completed");
		assert.equal(getRequest(s.t.db, asked.request_id)!.payload.applied, 1);
	} finally {
		s.t.cleanup();
	}
});

test("the front session's tools follow the phase, and policy approval is the user's answer to the text opencode-security rendered", async () => {
	const s = setup();
	try {
		const { run } = await s.engine.startRun({ request: "Review http://localhost:8080", frontSessionId: "front", sandbox: { enforced: false, reason: "test" } });
		assert.equal(accessOf(s.t.db, getBinding(s.t.db, "front")!), "front:scoping");
		assert.ok(toolsFor("front:scoping").some((x) => x.name === "define_run"));
		assert.ok(!toolsFor("front:attending").some((x) => x.name === "define_run"));
		assert.ok(!toolsFor("front:scoping").some((x) => x.name === "add_intents"), "only the planner creates intents");

		// nobody answers: nothing is approved
		const none = JSON.parse(await s.call("front", "request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }], reason: "the target" }));
		assert.equal(none.approved, false);
		await assert.rejects(s.call("front", "request_policy_approval", { rules: [{ effect: "deny", action: "net.connect", host: "*" }], reason: "all" }), /denies every connection/);

		let shown = "";
		const approve: CallContext["ask"] = async (r) => {
			shown = r.body;
			answerRequest(s.t.db, r.id, { approved: true }, "cli");
			return getRequest(s.t.db, r.id)!;
		};
		const ok = JSON.parse(await s.call("front", "request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }], reason: "the target" }, approve));
		assert.equal(ok.approved, true);
		assert.equal(ok.version, 1);
		assert.match(shown, /allow.*localhost/);
		const stored = s.t.db.prepare("SELECT approval FROM run_policies WHERE run_id = ?").get(run.id) as { approval: string };
		assert.equal(JSON.parse(stored.approval).method, "request:cli");

		const answer: CallContext["ask"] = async (r) => {
			answerRequest(s.t.db, r.id, { answers: [["Approve"]] }, "cli");
			return getRequest(s.t.db, r.id)!;
		};
		await assert.rejects(s.call("front", "define_run", { scope: { targets: [{ kind: "web_app", locator: "http://localhost:8080" }], modes: ["behavioral_test"] }, goals: [{ text: "g", success_criteria: "c" }] }), /requires the user's confirmation/);
		assert.match(await s.call("front", "ask_user", { questions: [{ question: "Scope: localhost:8080. OK?", header: "Scope", options: [{ label: "Approve" }, { label: "Change" }] }] }, answer), /"Approve"/);
		await s.call("front", "define_run", { scope: { targets: [{ kind: "web_app", locator: "http://localhost:8080" }], modes: ["behavioral_test"] }, goals: [{ text: "g", success_criteria: "c" }] });
		assert.equal(accessOf(s.t.db, getBinding(s.t.db, "front")!), "front:attending");
		assert.equal(frontSession(s.t.db, run.id), "front");
		assert.equal(s.sidecars[0]!.sandbox, "disabled");
	} finally {
		s.t.cleanup();
	}
});

test("stop ends the run with a partial report; continue reopens it for what the user adds", async () => {
	const s = setup();
	try {
		const run = await scoped(s);
		const round1 = s.sessions[0]!;
		const added = JSON.parse(await s.call(round1.id, "add_intents", { intents: [{ title: "Survey", objective: "Map the handlers", done_when: "mapped", method: "source_review" }] }));
		await s.call(round1.id, "dispatch_intents", { intent_ids: added.ids });
		assert.match(await s.engine.stop(), /stopped\. Report: /);
		assert.equal(getRun(s.t.db, run.id)!.status, "aborted");
		assert.equal(listIntents(s.t.db, run.id)[0]!.state, "cancelled");
		assert.ok(s.sessions.every((x) => x.interrupted === 1), "the round and the worker are stopped");
		await assert.rejects(s.engine.resume("front"), /no paused or live run/);

		// a stopped run without a message goes straight back to work; the front agent has the read tools of a live run again
		const again = await s.engine.continueRun("front2", "");
		assert.equal(again.run.status, "active");
		assert.equal(frontSession(s.t.db, run.id), "front2");
		await sleep(30);
		assert.match(s.sessions.at(-1)!.prompts[0]!, /continued this run after it was stopped/);
		assert.equal(accessOf(s.t.db, getBinding(s.t.db, "front2")!), "front:attending");
	} finally {
		s.t.cleanup();
	}
});

/** A run with one running worker, whose first round has ended. */
async function working(s: ReturnType<typeof setup>) {
	const run = await scoped(s);
	const round1 = s.sessions[0]!;
	const added = JSON.parse(await s.call(round1.id, "add_intents", { intents: [{ title: "Survey", objective: "Map the handlers", done_when: "mapped", method: "source_review" }] }));
	await s.call(round1.id, "dispatch_intents", { intent_ids: added.ids });
	await s.engine.onSessionEnd(round1.id);
	return { run, worker: s.sessions.find((x) => x.role === "worker")! };
}
const planners = (s: ReturnType<typeof setup>) => s.sessions.filter((x) => x.role === "planner");

test("a failed round is tried again after a wait and told the same changes; after three failures the user is told", async () => {
	const s = setup({ pauseOnProviderError: false }, 60);
	try {
		const { run, worker } = await working(s);
		await s.call(worker.id, "complete_intent", { outcome: "done", summary: "Mapped." });
		await s.engine.onSessionEnd(worker.id);
		await sleep(20);
		const round2 = planners(s)[1]!;
		assert.match(round2.prompts[0]!, /intent #1 "Survey" -> done/);
		await s.engine.onSessionFailed(round2.id, "HTTP 502: bad gateway");
		await sleep(20);
		assert.equal(planners(s).length, 2, "the next round waits; it does not start at once");
		await sleep(80);
		const round3 = planners(s)[2]!;
		assert.match(round3.prompts[0]!, /intent #1 "Survey" -> done/, "what the failed round was told is told again");
		assert.equal(getRun(s.t.db, run.id)!.status, "active");
		await s.engine.onSessionFailed(round3.id, "HTTP 502: bad gateway");
		await sleep(100);
		await s.engine.onSessionFailed(planners(s)[3]!.id, "HTTP 502: bad gateway");
		await sleep(100);
		assert.equal(planners(s).length, 4, "no further round is tried after three failures in a row");
		assert.equal(getRun(s.t.db, run.id)!.status, "needs_attention");
		assert.match(s.front.at(-1)!, /the planner's rounds failed several times in a row \(the model API failed for the planner: HTTP 502: bad gateway\)/);
		// a direction of the user starts the planner again, with the changes it still has not acted on
		await s.call("front", "add_hint", { text: "Try again now." });
		await sleep(20);
		assert.match(planners(s)[4]!.prompts[0]!, /intent #1 "Survey" -> done/);
	} finally {
		s.t.cleanup();
	}
});

test("a round stopped by a pause, or by a failure that pauses the run, is told its changes again after resume", async () => {
	for (const how of ["pause", "failure"] as const) {
		const s = setup();
		try {
			const { run, worker } = await working(s);
			await s.call(worker.id, "complete_intent", { outcome: "done", summary: "Mapped." });
			await s.engine.onSessionEnd(worker.id);
			await sleep(20);
			const round2 = planners(s)[1]!;
			assert.match(round2.prompts[0]!, /intent #1 "Survey" -> done/);
			if (how === "pause") {
				await s.engine.pause("user", "by the user");
				await s.engine.onSessionInterrupted(round2.id);
				assert.equal(round2.interrupted, 1);
			} else await s.engine.onSessionFailed(round2.id, "overloaded_error");
			assert.ok(isPaused(getRun(s.t.db, run.id)));
			await s.engine.resume("front");
			await sleep(20);
			const round3 = planners(s)[2]!;
			assert.match(round3.prompts[0]!, /paused and the user resumed it/);
			assert.match(round3.prompts[0]!, /intent #1 "Survey" -> done/, `${how}: the changes of the stopped round are not lost`);
		} finally {
			s.t.cleanup();
		}
	}
});

test("while workers run and nothing changes, a round looks at them from time to time", async () => {
	const s = setup({ plannerHeartbeatMinutes: 0.0005 });
	try {
		await working(s);
		assert.equal(planners(s).length, 1);
		await sleep(80);
		assert.equal(planners(s).length, 2);
		assert.match(planners(s)[1]!.prompts[0]!, /periodic check: look at running intents that need attention/);
		await s.engine.pause("user", "by the user");
		await sleep(80);
		assert.equal(planners(s).length, 2, "no round starts while the run is paused");
	} finally {
		s.t.cleanup();
	}
});

test("a round is told how long it has, and its tools say so when it is about to be stopped", async () => {
	const s = setup({ plannerTimeoutMinutes: 0.002 });
	try {
		await scoped(s);
		const round1 = s.sessions[0]!;
		assert.match(round1.prompts[0]!, /the round is stopped after 0\.002 min/);
		assert.doesNotMatch(await s.call(round1.id, "add_note", { text: "An early note of the round." }), /stopped in under a minute/);
		await sleep(70);
		assert.match(await s.call(round1.id, "add_note", { text: "A late note of the round." }), /This round is stopped in under a minute/);
		assert.doesNotMatch(await s.call("front", "run_overview", {}), /stopped in under a minute/, "only the planner's round is told");
	} finally {
		s.t.cleanup();
	}
});

test("the front session's replies are counted apart from the planner's, and a chosen model shows before its first reply", async () => {
	const s = setup({ workerModel: "anthropic/claude-sonnet-5-5" });
	try {
		const run = await scoped(s);
		const round1 = s.sessions[0]!;
		assert.deepEqual(runModels(s.t.db, run.id), { planner: "anthropic/claude-haiku-5-5", front: null, workers: ["anthropic/claude-sonnet-5-5"] }, "the models the next replies come from");
		const u = { input: 10, output: 5, cacheRead: 0, cacheWrite: 0, cost: 0.5, turns: 1 };
		s.engine.recordUsage("front", u, "anthropic/claude-opus-5-5");
		s.engine.recordUsage(round1.id, { ...u, cost: 0.25 }, "anthropic/claude-haiku-5-5");
		const usage = runUsage(s.t.db, run.id);
		assert.deepEqual([usage.front.cost, usage.planner.cost, usage.workers.cost, usage.total.cost, usage.workerSessions], [0.5, 0.25, 0, 0.75, 0]);
		assert.deepEqual(usageShares(s.t.db, run.id).map((x) => x.actor), ["front", "planner"]);
		assert.equal(runModels(s.t.db, run.id).front, "anthropic/claude-opus-5-5");
		// the activity record names the front session too
		insertActivity(s.t.db, { run_id: run.id, intent_id: null, actor: "front", kind: "say", summary: "The review has started." });
		assert.equal((s.t.db.prepare("SELECT actor FROM run_activity WHERE run_id = ?").get(run.id) as { actor: string }).actor, "front");
	} finally {
		s.t.cleanup();
	}
});

test("the web UI lists the planner's pending requests as waiting for the user", async () => {
	const s = setup();
	try {
		const run = await scoped(s);
		const round1 = s.sessions[0]!;
		assert.deepEqual(runStatus(s.t.db, run.id).waiting, []);
		const asked = JSON.parse(await s.call(round1.id, "request_user_decision", { question: "No direction remains for the goal. Abandon it?", options: [{ label: "Abandon the goal" }, { label: "Keep trying" }], goal_ids: [1] }));
		const policy = JSON.parse(await s.call(round1.id, "request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "localhost", ports: "9090" }], reason: "the admin port" }));
		// the front session presenting the planner's policy request is that request, not a second one
		insertActivity(s.t.db, { run_id: run.id, intent_id: null, actor: "front", kind: "tool", tool: "request_policy_approval", summary: `request #${policy.request_id}`, state: "running" });
		const waiting = runStatus(s.t.db, run.id).waiting;
		assert.deepEqual(waiting.map((w) => [w.id, w.tool, w.actor]), [[-asked.request_id, "request_user_decision", "planner"], [-policy.request_id, "request_policy_approval", "planner"]]);
		assert.match(waiting[0]!.summary, /No direction remains/);
		answerRequest(s.t.db, asked.request_id, { choice: "Keep trying" }, "cli");
		assert.deepEqual(runStatus(s.t.db, run.id).waiting.map((w) => w.id), [-policy.request_id]);
	} finally {
		s.t.cleanup();
	}
});
