// opencode-security.json changed while a run is paused (docs/DESIGN.md §31): the resumed run follows
// the file. Its own settings (sandbox, autoMode, outputLanguage) change only when the file changed
// them since the run last read it, and a paused worker launched with another model is replaced.
import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { DEFAULT_CONFIG, type SecurityConfig } from "../src/config.ts";
import { getBinding } from "../src/core/ext.ts";
import { getEnforcement } from "../src/core/policy-store.ts";
import { defineRun, getNodeRow, getRun, getRunLanguage, getRunSettings, isPaused, listIntents } from "../src/core/store.ts";
import { Engine, type EngineHost, type ModelRef, SANDBOX_SETTING_OFF } from "../src/engine/engine.ts";
import { callTool, SECURITY_TOOLS } from "../src/tools/registry.ts";
import { confirm, tempDb } from "./helpers.ts";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup(overrides: Partial<SecurityConfig> = {}) {
	const t = tempDb();
	const sessions: Array<{ id: string; role: string; model?: ModelRef; prompts: string[] }> = [];
	let probe: string | undefined;
	let reloads = 0;
	const host: EngineHost = {
		createSession: async (input) => {
			const id = `ses_${sessions.length + 1}`;
			sessions.push({ id, role: input.role, ...(input.model ? { model: input.model } : {}), prompts: [] });
			return id;
		},
		prompt: async (id, text) => {
			sessions.find((s) => s.id === id)!.prompts.push(text);
		},
		interrupt: async () => {},
		notifyFront: async () => {},
		frontModel: async () => ({ providerID: "anthropic", id: "claude-haiku-5-5" }),
		startSidecar: async () => undefined,
		stopSidecar: () => {},
		reloadConfig: () => void reloads++,
		probeSandbox: async () => probe,
	};
	const config: SecurityConfig = { ...DEFAULT_CONFIG, wakeDebounceMs: 0, maxWorkers: 2, ...overrides };
	const engine = new Engine({ cwd: t.dir, db: () => t.db, host, config: () => config, failedRoundRetryMs: 20 });
	const call = (sessionId: string, name: string, args: unknown) => {
		const binding = getBinding(t.db, sessionId)!;
		const tool = SECURITY_TOOLS.find((x) => x.name === name)!;
		return callTool(tool, { db: t.db, role: binding.role === "worker" ? "worker" : "planner", cwd: t.dir, dataDir: join(t.dir, "opencode-security"), ...(binding.intent_id ? { intentId: binding.intent_id } : {}), binding, engine, ask: async (r) => r }, args);
	};
	const planners = () => sessions.filter((x) => x.role === "planner");
	const workers = () => sessions.filter((x) => x.role === "worker");
	return { t, engine, sessions, config, call, planners, workers, setProbe: (p: string | undefined) => (probe = p), reloads: () => reloads };
}

async function working(s: ReturnType<typeof setup>) {
	const { run } = await s.engine.startRun({ request: "Review the admin API", frontSessionId: "front", sandbox: { enforced: true } });
	confirm(s.t.db, run.id);
	defineRun(s.t.db, run.id, { scope: { targets: [{ kind: "repository", locator: s.t.dir }], modes: ["source_review"] }, goals: [{ text: "Authorization", success_criteria: "each endpoint reviewed" }] });
	s.engine.onDefined();
	await sleep(30);
	const round1 = s.planners()[0]!;
	const added = JSON.parse(await s.call(round1.id, "add_intents", { intents: [{ title: "Survey", objective: "Map the handlers", done_when: "mapped", method: "source_review" }] }));
	await s.call(round1.id, "dispatch_intents", { intent_ids: added.ids });
	await s.engine.onSessionEnd(round1.id);
	return run;
}

test("a run keeps the settings it read; on resume it takes what the file changed since, and keeps what the user switched for the run alone", async () => {
	const s = setup();
	try {
		const run = await working(s);
		assert.deepEqual(getRunSettings(s.t.db, run.id), { autoMode: false, sandbox: true, outputLanguage: "auto" });
		await s.engine.pause("user", "by the user");
		s.config.autoMode = true;
		s.config.outputLanguage = "Korean";
		const said = await s.engine.resume("front");
		assert.equal(s.reloads(), 1, "the file is read again");
		assert.match(said, /Changed settings applied: auto mode is now on: the user may be away; records and reports are written in Korean from now on/);
		assert.equal(getRun(s.t.db, run.id)!.auto_mode, 1);
		assert.deepEqual(getRunLanguage(s.t.db, run.id), { name: "Korean", fixed: true });
		await sleep(30);
		assert.match(s.planners().at(-1)!.prompts[0]!, /opencode-security\.json was changed meanwhile: auto mode is now on/);
		// The user switches auto mode off for this run; the file still says on, and did not change: it stays off.
		s.engine.setAuto(false);
		await s.engine.pause("user", "by the user");
		assert.doesNotMatch(await s.engine.resume("front"), /Changed settings/);
		assert.equal(getRun(s.t.db, run.id)!.auto_mode, 0);
	} finally {
		s.t.cleanup();
	}
});

test("the sandbox follows the file on resume; turning it on when it cannot start leaves the run paused", async () => {
	const s = setup();
	try {
		const run = await working(s);
		await s.engine.pause("user", "by the user");
		s.config.sandbox = false;
		assert.match(await s.engine.resume("front"), /the sandbox is now OFF/);
		assert.deepEqual([getEnforcement(s.t.db, run.id)!.sandbox, getEnforcement(s.t.db, run.id)!.reason], ["disabled", SANDBOX_SETTING_OFF]);
		await s.engine.pause("user", "by the user");
		s.config.sandbox = true;
		s.setProbe("bubblewrap is missing");
		await assert.rejects(s.engine.resume("front"), /turns the sandbox on, but it cannot start \(bubblewrap is missing\)/);
		assert.ok(isPaused(getRun(s.t.db, run.id)), "still paused");
		assert.equal(getEnforcement(s.t.db, run.id)!.sandbox, "disabled");
		s.setProbe(undefined);
		assert.match(await s.engine.resume("front"), /the sandbox is now ON/);
		assert.equal(getEnforcement(s.t.db, run.id)!.sandbox, "enforced");
	} finally {
		s.t.cleanup();
	}
});

test("a paused worker continues in its session with the same model, and is replaced by a new worker when the model changed", async () => {
	const s = setup();
	try {
		const run = await working(s);
		const first = s.workers()[0]!;
		assert.deepEqual(first.model, { providerID: "anthropic", id: "claude-haiku-5-5" });
		const intent = listIntents(s.t.db, run.id, ["running"])[0]!;
		assert.equal(getNodeRow(s.t.db, intent.id)!.body.subagent.launch, "anthropic/claude-haiku-5-5");
		// Same settings: the worker goes on in its session.
		await s.engine.pause("user", "by the user");
		await s.engine.resume("front");
		await sleep(30);
		assert.equal(s.workers().length, 1);
		assert.match(first.prompts.at(-1)!, /Continue intent #1/);
		// Another worker model: a new worker with it takes the intent over.
		await s.engine.pause("user", "by the user");
		s.config.workerModel = "anthropic/claude-sonnet-5-5#high";
		await s.engine.resume("front");
		await sleep(30);
		assert.equal(s.workers().length, 2);
		const second = s.workers()[1]!;
		assert.deepEqual(second.model, { providerID: "anthropic", id: "claude-sonnet-5-5", variant: "high" });
		assert.equal(getNodeRow(s.t.db, intent.id)!.body.subagent.launch, "anthropic/claude-sonnet-5-5#high");
		assert.equal(getNodeRow(s.t.db, intent.id)!.state, "running");
	} finally {
		s.t.cleanup();
	}
});
