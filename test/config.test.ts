// Settings: the planner's and the workers' model and thinking level, and what is said about bad values.
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { type CatalogModel, loadConfig, modelProblem, roleModel } from "../src/config.ts";
import { tempDir } from "./helpers.ts";

const load = (settings: unknown) => {
	const t = tempDir();
	mkdirSync(join(t.dir, "p"));
	writeFileSync(join(t.dir, "p", "opencode-security.json"), JSON.stringify(settings));
	const prior = process.env.OPENCODE_SECURITY_CONFIG;
	delete process.env.OPENCODE_SECURITY_CONFIG;
	try {
		return loadConfig(join(t.dir, "none"), join(t.dir, "p"));
	} finally {
		if (prior !== undefined) process.env.OPENCODE_SECURITY_CONFIG = prior;
		t.cleanup();
	}
};

test("model and thinking settings are read, and bad values are named", () => {
	const ok = load({ plannerModel: "anthropic/claude-opus-5#max", workerModel: " anthropic/claude-haiku-5-5 ", plannerThinking: "high", workerThinking: "low" });
	assert.deepEqual(ok.warnings, []);
	assert.deepEqual([ok.config.plannerModel, ok.config.workerModel, ok.config.plannerThinking, ok.config.workerThinking], ["anthropic/claude-opus-5#max", "anthropic/claude-haiku-5-5", "high", "low"]);

	const bad = load({ plannerModel: "claude-opus", workerModel: 5, plannerThinking: "very high", workerThinking: "", maxWorkers: 99 });
	assert.deepEqual([bad.config.plannerModel, bad.config.workerModel, bad.config.plannerThinking, bad.config.workerThinking, bad.config.maxWorkers], [undefined, undefined, undefined, undefined, 8]);
	assert.equal(bad.warnings.length, 5);
	assert.match(bad.warnings.join("\n"), /plannerModel must look like "provider\/model-id".*\n.*workerModel must look like.*\n.*plannerThinking must be the id of a model variant.*\n.*workerThinking must be/);

	// Settings that were removed are ignored without stopping anything.
	assert.deepEqual(load({ reportThinking: "high" }).warnings, []);
});

test("the control panel's key: ctrl+] unless the settings name another key or none", () => {
	assert.equal(load({}).config.panelShortcut, "ctrl+]");
	for (const [given, used] of [["<leader>z", "<leader>z"], [" Ctrl+G ", "ctrl+g"], ["none", "none"]]) {
		const r = load({ panelShortcut: given });
		assert.deepEqual([r.config.panelShortcut, r.warnings], [used, []], given);
	}
	for (const bad of ["", "ctrl+x z", "ctrl+a,ctrl+b", 5]) {
		const r = load({ panelShortcut: bad });
		assert.equal(r.config.panelShortcut, "ctrl+]");
		assert.match(r.warnings.join("\n"), /panelShortcut must be one key/, String(bad));
	}
});

test("a role's model: configured or the front session's, with the thinking setting over the variant", () => {
	const front = { providerID: "anthropic", id: "claude-sonnet-5-5", variant: "medium" };
	assert.deepEqual(roleModel({}, "worker", front), front);
	assert.deepEqual(roleModel({ workerThinking: "high" }, "worker", front), { ...front, variant: "high" });
	assert.deepEqual(roleModel({ workerThinking: "high" }, "planner", front), front);
	assert.deepEqual(roleModel({ plannerModel: "openai/gpt-6" }, "planner", front), { providerID: "openai", id: "gpt-6" });
	assert.deepEqual(roleModel({ plannerModel: "openai/gpt-6#low" }, "planner", front), { providerID: "openai", id: "gpt-6", variant: "low" });
	assert.deepEqual(roleModel({ plannerModel: "openai/gpt-6#low", plannerThinking: "xhigh" }, "planner", front), { providerID: "openai", id: "gpt-6", variant: "xhigh" });
	assert.equal(roleModel({ workerThinking: "high" }, "worker", undefined), undefined);
});

test("a model or thinking level opencode does not have is reported with what exists", () => {
	const catalog: CatalogModel[] = [
		{ providerID: "anthropic", id: "claude-sonnet-5-5", variants: [{ id: "low" }, { id: "high" }] },
		{ providerID: "x", id: "plain", variants: [] },
	];
	const sonnet = { providerID: "anthropic", id: "claude-sonnet-5-5" };
	const set = { model: true, thinking: true };
	assert.equal(modelProblem("worker", sonnet, catalog, set), undefined);
	assert.equal(modelProblem("worker", { ...sonnet, variant: "high" }, catalog, set), undefined);
	assert.equal(modelProblem("worker", { ...sonnet, variant: "default" }, catalog, set), undefined);
	assert.equal(modelProblem("worker", { ...sonnet, variant: "max" }, catalog, set), 'workerThinking "max" is not available for anthropic/claude-sonnet-5-5; its variants are: low, high');
	assert.match(modelProblem("planner", { ...sonnet, variant: "max" }, catalog, { model: true, thinking: false })!, /^the variant "max" of plannerModel is not available/);
	assert.match(modelProblem("planner", { providerID: "x", id: "plain", variant: "high" }, catalog, set)!, /this model has no variants, so leave the thinking level out/);
	assert.match(modelProblem("planner", { providerID: "x", id: "gone" }, catalog, set)!, /plannerModel "x\/gone" is not a model opencode has/);
	// The front session's own model is opencode's business: it is not second-guessed.
	assert.equal(modelProblem("planner", { providerID: "x", id: "gone" }, catalog, { model: false, thinking: false }), undefined);
});
