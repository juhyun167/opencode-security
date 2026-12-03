// Guidance the prompts and tool descriptions must carry (the wording is matched loosely across line breaks).
import assert from "node:assert/strict";
import { test } from "node:test";
import { attentionMessage, finalMessage, frontPrompt, plannerPrompt, roundMessage, workerPrompt } from "../src/prompts.ts";
import { SECURITY_TOOLS } from "../src/tools/registry.ts";

const description = (name: string) => SECURITY_TOOLS.find((t) => t.name === name)!.description;

test("the planner looks for depth, closes a direction only on used-up approaches, and confirms by a proof of concept", () => {
	const text = plannerPrompt("English", 8);
	for (const re of [
		/which deeper or stronger approach\s+toward it is still untried/,
		/Depth comes before breadth/,
		/closed only by a negative fact whose evidence shows that the\s+approaches fitting the target were used up/,
		/This restraint is about\s+duplicates, not about dispatching less/,
		/confirmed only by a proof of concept that was run against it\s+as it is/,
		/A worker other than the one\s+that reported the finding then checks it/,
		/amend to likely a\s+confirmed finding that rests on a code trace alone/,
		/a single\s+attempt, or no account of what was tried/,
	])
		assert.match(text, re);
	for (const prompt of [text, frontPrompt("English", "scoping"), frontPrompt("English", "attending"), workerPrompt()]) {
		assert.doesNotMatch(prompt, /low-impact verification/);
		assert.doesNotMatch(prompt, /Do not modify the target's source code or configuration/);
	}
});

test("a worker uses up the ways around an obstacle, and a proof of concept confirms only against the unmodified target", () => {
	const text = `${workerPrompt()}\n${description("report_finding")}\n${description("record_facts")}`;
	for (const re of [
		/A first obstacle does not settle your intent/,
		/use up the ways around that\s+obstacle that fit this target/,
		/list in the fact's\s+detail what you tried and how the target answered each attempt/,
		/A refusal by opencode-security is never an obstacle to get around/,
		/work on a copy in your artifact directory/,
		/leave the finding likely and return the proof of concept as a lead/,
		/confirmed requires a proof of concept you ran against the unmodified target/,
		/not only a precondition/,
		/When the modes do not include behavioral_test, confirmed means you traced the vulnerable code path end to end/,
		/name a finding in confirms only after you ran a proof of concept/,
	])
		assert.match(text, re);
});

test("advisories are the user's requirements only, and the messages of a run say what they must", () => {
	assert.match(description("request_policy_approval"), /Requirements the user states that rules cannot express go in advisories, in the user's words.*Add none of your own/);
	const round = roundMessage({ runId: 1, round: 2, time: "now", minutes: 15, lead: "", changes: "", notes: "", requests: "", leads: "", overview: "Status: active" });
	assert.match(round, /the round is stopped after 15 min/);
	assert.match(round, /periodic check: look at running intents that need attention, then judge goals/);
	assert.match(finalMessage(1, "completed", "report.md", "Goals:\n  goal #1 [met] Authorization"), /What the review record shows:\nGoals:\n  goal #1 \[met\] Authorization/);
	assert.doesNotMatch(finalMessage(1, "completed", "report.md"), /What the review record shows/);
	assert.match(attentionMessage(1, 2, "HTTP 502"), /failed several times in a row \(HTTP 502\).*security_add_hint starts the planner again/);
	assert.match(attentionMessage(1, 2), /no work is in progress and 2 goal\(s\) remain open/);
});
