// Auto mode (docs/DESIGN.md §36) against a fake host: requests nobody answers in time are answered by
// the reviewer, a login counts as not possible, the planner is told who answered, a paused run is
// resumed by itself, a stalled one goes on, and what was decided is in the report.
import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { DEFAULT_CONFIG, type SecurityConfig } from "../src/config.ts";
import { shownAsks } from "../src/core/asks.ts";
import { answerRequest, createRequest, getBinding, getRequest, pendingRequests } from "../src/core/ext.ts";
import { getPolicy } from "../src/core/policy-store.ts";
import { renderReport } from "../src/core/report.ts";
import { defineRun, getRun, isPaused, listGoals, setRunAuto } from "../src/core/store.ts";
import { autoJudge, parseVerdict } from "../src/engine/auto.ts";
import { Engine, type EngineHost } from "../src/engine/engine.ts";
import { LOGIN_DECLINE } from "../src/engine/login.ts";
import { autoModeNote } from "../src/prompts.ts";
import { callTool, SECURITY_TOOLS, type CallContext } from "../src/tools/registry.ts";
import { approvePolicy, confirm, tempDb } from "./helpers.ts";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const BROWSER = [{ effect: "allow" as const, action: "net.connect" as const, host: "localhost", ports: "8080" }, { effect: "allow" as const, action: "browser.use" as const }];

function setup(opts: { config?: Partial<SecurityConfig>; reply?: (system: string, user: string) => string | Promise<string> } = {}) {
	const t = tempDb();
	const sessions: Array<{ id: string; role: string; prompts: string[] }> = [];
	const front: string[] = [];
	const calls: string[] = [];
	const host: EngineHost = {
		createSession: async (input) => {
			const id = `ses_${sessions.length + 1}`;
			sessions.push({ id, role: input.role, prompts: [] });
			return id;
		},
		prompt: async (id, text) => {
			sessions.find((s) => s.id === id)!.prompts.push(text);
		},
		interrupt: async () => {},
		notifyFront: async (_id, text) => {
			front.push(text);
		},
		frontModel: async () => ({ providerID: "anthropic", id: "claude-haiku-5-5" }),
		startSidecar: async () => undefined,
		stopSidecar: () => {},
		...(opts.reply
			? {
					complete: async (system: string, user: string) => {
						calls.push(user);
						return opts.reply!(system, user);
					},
				}
			: {}),
	};
	const config = { ...DEFAULT_CONFIG, wakeDebounceMs: 0, maxWorkers: 2, ...opts.config };
	const engine = new Engine({ cwd: t.dir, db: () => t.db, host, config: () => config, failedRoundRetryMs: 20 });
	engine.autoWaitMs = 30;
	const login: CallContext["login"] = { env: (run) => ({ cwd: t.dir, runDir: join(t.dir, "runs", String(run.id)), channel: "chromium", timeoutMinutes: 15, available: true }), run: async () => ({ saved: false }) };
	const call = (sessionId: string, name: string, args: unknown) => {
		const binding = getBinding(t.db, sessionId)!;
		const tool = SECURITY_TOOLS.find((x) => x.name === name)!;
		return callTool(tool, { db: t.db, role: "planner", cwd: t.dir, dataDir: join(t.dir, "opencode-security"), binding, engine, ask: async (r) => r, login }, args);
	};
	const tick = () => (engine as unknown as { tick(): Promise<void> }).tick();
	/** Ticks until the reviewer's answers are in (the wait is 30 ms in tests). */
	const settle = async () => {
		await tick();
		await sleep(40);
		await tick();
		await sleep(20);
		await tick();
		await sleep(30);
	};
	const planners = () => sessions.filter((x) => x.role === "planner");
	return { t, engine, sessions, front, calls, call, tick, settle, planners };
}

async function active(s: ReturnType<typeof setup>, opts: { auto?: boolean; request?: string } = {}) {
	const { run } = await s.engine.startRun({ request: opts.request ?? "Review the shop API at http://localhost:8080", frontSessionId: "front", sandbox: { enforced: true }, auto: opts.auto ?? true });
	confirm(s.t.db, run.id);
	approvePolicy(s.t.db, run.id, BROWSER);
	defineRun(s.t.db, run.id, { scope: { targets: [{ kind: "repository", locator: s.t.dir }], modes: ["source_review"] }, goals: [{ text: "Authorization", success_criteria: "each endpoint reviewed" }] });
	s.engine.onDefined();
	await sleep(30);
	return run;
}

const verdict = (choice: number, reason: string, note = "") => JSON.stringify({ choice, reason, note });

test("the reviewer's reply: a verdict the question can take, or none", async () => {
	const q = { kind: "question" as const, askedBy: "planner" as const, body: "Abandon goal 2?", options: [{ label: "Abandon goal 2" }, { label: "Keep trying" }, { label: "Other", typed: "required" as const }] };
	assert.deepEqual(parseVerdict(`Sure: ${verdict(1, "Not out of reach.", "Try the API.")}`, q), { choice: 1, reason: "Not out of reach.", note: "Try the API." });
	assert.equal(parseVerdict(verdict(3, "x"), q), undefined, "no such option");
	assert.equal(parseVerdict(verdict(2, "x"), q), undefined, "an option that takes text needs its text");
	assert.equal(parseVerdict(verdict(0, ""), q), undefined, "a verdict needs its reason");
	let n = 0;
	const v = await autoJudge(async () => (n++ ? verdict(0, "ok") : "I think yes"), "<request>r</request>", q);
	assert.deepEqual([n, v?.choice], [2, 0], "one more try after a reply that is not a verdict");
	assert.equal(await autoJudge(async () => "no", "", q), undefined);
});

test("a policy request nobody answers is approved by the reviewer; the planner is told who answered, and the report lists it", async () => {
	const s = setup({ reply: () => verdict(0, "The user named the shop API as the target and stated no limit on its ports.") });
	try {
		const run = await active(s);
		const round1 = s.planners()[0]!;
		assert.match(round1.prompts[0]!, /Auto mode is on: the user may be away/);
		const r = JSON.parse(await s.call(round1.id, "request_policy_approval", { rules: [...BROWSER, { effect: "allow", action: "net.connect", host: "localhost", ports: "8443" }], reason: "the admin listener" }));
		await s.engine.onSessionEnd(round1.id);
		await s.tick();
		assert.equal(getRequest(s.t.db, r.request_id)!.state, "pending", "it waits for the user first");
		await s.settle();
		const req = getRequest(s.t.db, r.request_id)!;
		assert.deepEqual([req.state, req.via, req.answer?.approved], ["answered", "auto", true]);
		assert.match(s.calls[0]!, /<request>\nReview the shop API at http:\/\/localhost:8080\n<\/request>/);
		assert.match(s.calls[0]!, /<kind>a change of the network rules, asked by the planner<\/kind>/);
		const pv = getPolicy(s.t.db, run.id)!;
		assert.equal(pv.approval.method, "request:auto");
		assert.ok(pv.policy.rules.some((x) => x.ports === "8443"));
		assert.match(s.planners()[1]!.prompts[0]!, /Auto mode's reviewer \(the user did not answer\) approved your policy request/);
		const report = renderReport(s.t.db, run.id, { runDir: join(s.t.dir, "runs", String(run.id)) } as never);
		assert.match(report, /approved by auto mode/);
		assert.match(report, /Decided by auto mode[\s\S]*request #\d+ \(Rules of engagement for run #\d+ \(version \d+\)\): approved\. The user named the shop API/);
	} finally {
		s.t.cleanup();
	}
});

test("a rejected policy says what crosses the user's words; a question is answered with an option or with text", async () => {
	const replies = [verdict(1, "The user wrote that production must not be touched.", "Request staging-cdn again without www."), verdict(0, "Two attempts do not show the goal is out of reach.", "Not tried: the JSON API.")];
	const s = setup({ reply: () => replies.shift() ?? verdict(0, "x") });
	try {
		const run = await active(s);
		const round1 = s.planners()[0]!;
		const p = JSON.parse(await s.call(round1.id, "request_policy_approval", { rules: [...BROWSER, { effect: "allow", action: "net.connect", host: "www.example.com" }], reason: "the CDN" }));
		await s.engine.onSessionEnd(round1.id);
		await s.settle();
		assert.deepEqual(getRequest(s.t.db, p.request_id)!.answer, { approved: false, feedback: "Request staging-cdn again without www.", reason: "The user wrote that production must not be touched." });
		const round2 = s.planners().at(-1)!;
		assert.match(round2.prompts[0]!, /Auto mode's reviewer \(the user did not answer\) rejected your policy request #\d+ with this feedback: Request staging-cdn again without www\. Reason: The user wrote that production/);
		const goal = listGoals(s.t.db, run.id)[0]!;
		const d = JSON.parse(await s.call(round2.id, "request_user_decision", { question: "Keep the goal on authorization?", options: [{ label: "Keep trying" }, { label: "Abandon goal 1" }], goal_ids: [goal.seq] }));
		await s.engine.onSessionEnd(round2.id);
		await s.settle();
		assert.deepEqual(getRequest(s.t.db, d.request_id)!.answer, { choice: "Keep trying", reason: "Two attempts do not show the goal is out of reach. Not tried: the JSON API." });
		assert.match(s.planners().at(-1)!.prompts[0]!, /Auto mode's reviewer answered your request #\d+ .* in the place of the user, who did not answer: Keep trying\. Two attempts do not show the goal is out of reach\. Not tried: the JSON API\./);
	} finally {
		s.t.cleanup();
	}
});

test("a goal kept twice with nothing new recorded since: a third request to abandon it is left to the user", async () => {
	const s = setup({ reply: () => verdict(0, "Not out of reach.") });
	try {
		const run = await active(s);
		const goal = listGoals(s.t.db, run.id)[0]!;
		const ask = () => createRequest(s.t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "Abandon?", body: "b", payload: { question: "Abandon goal 1?", options: ["Keep trying", "Abandon goal 1"], goal_ids: [goal.id] } });
		for (let i = 0; i < 2; i++) {
			const r = ask();
			await s.settle();
			assert.equal(getRequest(s.t.db, r.id)!.via, "auto");
		}
		const third = ask();
		await s.settle();
		await s.settle();
		assert.equal(getRequest(s.t.db, third.id)!.state, "pending");
		assert.equal(s.calls.length, 2);
	} finally {
		s.t.cleanup();
	}
});

test("a login nobody answers is not possible for now: the next one is not asked at all, until the user shows up", async () => {
	const s = setup({ reply: () => verdict(0, "x") });
	try {
		const run = await active(s);
		const round1 = s.planners()[0]!;
		const a = JSON.parse(await s.call(round1.id, "request_user_login", { name: "alice", url: "http://localhost:8080/login", reason: "the admin account" }));
		await s.engine.onSessionEnd(round1.id);
		await s.settle();
		const first = getRequest(s.t.db, a.request_id)!;
		assert.deepEqual([first.via, first.answer?.choice], ["auto", LOGIN_DECLINE]);
		const round2 = s.planners().at(-1)!;
		assert.match(round2.prompts[0]!, /Your login request #\d+ \("alice"\) was not answered: Nobody answered within 1 s \(auto mode: the user is away\)\..*Do not ask the user about it again until you are told they are back/);
		// Away: the next login is answered at the first tick, without waiting.
		const b = JSON.parse(await s.call(round2.id, "request_user_login", { name: "bob", url: "http://localhost:8080/login", reason: "a customer account" }));
		await s.engine.onSessionEnd(round2.id);
		await s.tick();
		await sleep(10);
		assert.match(String(getRequest(s.t.db, b.request_id)!.answer?.reason), /has not shown up since/);
		// The user writes to the front session: they are back, and the planner is told.
		await sleep(20);
		await s.engine.onSessionEnd(s.planners().at(-1)!.id);
		s.engine.heardUser("I am back, carry on");
		await sleep(30);
		assert.match(s.planners().at(-1)!.prompts[0]!, /The user is back: a login by the user may be asked for again\./);
		assert.equal(s.calls.length, 0, "a login is never put to the reviewer");
		assert.match(renderReport(s.t.db, run.id, { runDir: join(s.t.dir, "runs", String(run.id)) } as never), /login "alice" \(request #\d+\): not opened, the user is away/);
	} finally {
		s.t.cleanup();
	}
});

test("nothing is answered with auto mode off, before the scope is confirmed, for opencode-security's own questions, or when the user answered first", async () => {
	const s = setup({ reply: () => verdict(0, "x") });
	try {
		const run = await active(s, { auto: false });
		const r = createRequest(s.t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "q", body: "b", payload: { options: ["A", "B"] } });
		const sys = createRequest(s.t.db, { runId: run.id, kind: "decision", askedBy: "system", title: "Stop?", body: "b", payload: { options: ["Stop", "Cancel"] } });
		await s.settle();
		assert.equal(getRequest(s.t.db, r.id)!.state, "pending");
		assert.match(s.engine.setAuto(true), /auto mode is now on for run #\d+/);
		await s.settle();
		assert.equal(getRequest(s.t.db, r.id)!.via, "auto");
		assert.equal(getRequest(s.t.db, sys.id)!.state, "pending", "opencode-security's own questions wait for the user");
		const mine = createRequest(s.t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "q2", body: "b", payload: { options: ["A", "B"] } });
		answerRequest(s.t.db, mine.id, { choice: "B" }, "cli");
		await s.settle();
		assert.equal(getRequest(s.t.db, mine.id)!.via, "cli");
		assert.match(s.engine.setAuto(false), /auto mode is now off/);
		assert.equal(getRun(s.t.db, run.id)!.auto_mode, 0);
	} finally {
		s.t.cleanup();
	}
	const scoping = setup({ reply: () => verdict(0, "x") });
	try {
		const { run } = await scoping.engine.startRun({ request: "r", frontSessionId: "front", sandbox: { enforced: true }, auto: true });
		const r = createRequest(scoping.t.db, { runId: run.id, kind: "policy", askedBy: "front", title: "first rules", body: "b", payload: {} });
		await scoping.settle();
		assert.equal(getRequest(scoping.t.db, r.id)!.state, "pending", "the first rules are the user's");
		assert.equal(pendingRequests(scoping.t.db, run.id).length, 1);
	} finally {
		scoping.t.cleanup();
	}
});

test("a reviewer that gives no usable answer three times leaves the request to the user", async () => {
	const s = setup({ reply: () => "I cannot decide" });
	try {
		const run = await active(s);
		const r = createRequest(s.t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "q", body: "b", payload: { options: ["A", "B"] } });
		for (let i = 0; i < 5; i++) await s.settle();
		assert.equal(getRequest(s.t.db, r.id)!.state, "pending");
		assert.equal(s.calls.length, 6, "three reviews of two tries each");
	} finally {
		s.t.cleanup();
	}
});

test("the web UI's question window is told when auto mode answers, and no longer when it will not", async () => {
	const s = setup({ reply: () => "I cannot decide" });
	try {
		const run = await active(s, { auto: false });
		const r = createRequest(s.t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "q", body: "b", payload: { options: ["A", "B"] } });
		await s.tick();
		assert.equal(shownAsks(s.t.db)[0]!.auto_at, undefined, "auto mode is off");
		s.engine.setAuto(true);
		const before = Date.now();
		await s.tick();
		const at = Date.parse(shownAsks(s.t.db)[0]!.auto_at ?? "");
		assert.ok(at >= before && at <= Date.now() + 30, "when the wait of auto mode ends");
		s.engine.setAuto(false);
		await s.tick();
		assert.equal(shownAsks(s.t.db)[0]!.auto_at, undefined, "switched off: the request waits for the user");
		// The reviewer gives no usable answer three times: the request is left to the user, and the page says nothing of auto mode.
		s.engine.setAuto(true);
		for (let i = 0; i < 5; i++) await s.settle();
		assert.equal(getRequest(s.t.db, r.id)!.state, "pending");
		await s.tick();
		assert.equal(shownAsks(s.t.db)[0]!.auto_at, undefined);
	} finally {
		s.t.cleanup();
	}
});

test("a run paused by a model API failure is resumed by auto mode; a refused key is not tried again", async () => {
	for (const error of ["HTTP 529: overloaded", "HTTP 401: invalid api key"]) {
		const s = setup();
		try {
			const run = await active(s);
			await s.engine.onSessionFailed(s.planners()[0]!.id, error);
			assert.ok(isPaused(getRun(s.t.db, run.id)));
			await sleep(80);
			if (error.includes("401")) {
				assert.ok(isPaused(getRun(s.t.db, run.id)), "a refused key stays paused");
				assert.match(s.front.at(-1)!, /Auto mode does not resume it \(trying again does not cure this failure\)/);
			} else {
				assert.match(s.front.at(-1)!, /Auto mode resumes it in under 1 min \(try 1 of 6\)/);
				assert.ok(!isPaused(getRun(s.t.db, run.id)), "resumed");
				assert.match(s.planners().at(-1)!.prompts[0]!, /paused after a model API failure and auto mode resumed it/);
			}
		} finally {
			s.t.cleanup();
		}
	}
});

test("goals open and nothing in progress: auto mode starts the planner again instead of waiting for the user", async () => {
	const s = setup();
	try {
		const run = await active(s);
		for (let i = 0; i < 3; i++) {
			await s.engine.onSessionEnd(s.planners().at(-1)!.id);
			await sleep(30);
		}
		assert.notEqual(getRun(s.t.db, run.id)!.status, "needs_attention");
		assert.match(s.planners().at(-1)!.prompts[0]!, /Auto mode: goals are open, nothing is in progress, and the user is away/);
	} finally {
		s.t.cleanup();
	}
});

test("auto mode for the next run, its status, and the round message note", async () => {
	const s = setup();
	try {
		assert.match(s.engine.autoStatus(), /auto mode is off for the next run/);
		assert.match(s.engine.setAuto(true), /on for the next run/);
		const { run } = await s.engine.startRun({ request: "r", frontSessionId: "front", sandbox: { enforced: true } });
		assert.equal(getRun(s.t.db, run.id)!.auto_mode, 1);
		assert.match(s.engine.autoStatus(), new RegExp(`auto mode is on for run #${run.id}`));
		assert.equal(setRunAuto(s.t.db, run.id, true), false, "already on");
		assert.match(autoModeNote(30), /waits 30 s for\nthem/);
	} finally {
		s.t.cleanup();
	}
});
