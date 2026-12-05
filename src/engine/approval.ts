// Drafting a network policy for the user's approval and applying the answer (docs/DESIGN.md §4.7).
// The text shown is rendered here, never by the model; its digest is stored with the approval.
import { type Db, nowIso } from "../core/db.ts";
import { answerRequest, createRequest, getRequest, markApplied, type UserRequest } from "../core/ext.ts";
import { getPolicy, savePolicy } from "../core/policy-store.ts";
import { addEvent, ReviewError, type RunRow, truncate } from "../core/store.ts";
import { browserAvailability } from "../browser/install.ts";
import { ghidraAvailability } from "../ghidra/client.ts";
import { browserAllowed, diffPolicy, ghidraAllowed, isCatchAllDeny, needsInspection, type Policy, PolicyError, type PolicyRule, renderPolicy, ruleLine, sshBlockedByHttpRules, validatePolicy } from "../policy/policy.ts";
import { tunnelPatched } from "../sandbox/runtime.ts";

export const POLICY_QUESTION = "Approve this policy? It takes effect immediately for every command of this run.";

/** Validate a drafted policy and store it as a pending request. Throws ReviewError when the draft is invalid. */
export function draftPolicyRequest(db: Db, run: RunRow, params: { rules?: unknown; advisories?: unknown; reason?: unknown }, askedBy: "front" | "planner"): UserRequest {
	const reason = String(params?.reason ?? "").trim();
	if (reason.length < 3) throw new ReviewError("reason is required");
	let policy: Policy;
	try {
		// Only the user switches rules off; a draft cannot carry that flag.
		const rules = Array.isArray(params?.rules) ? (params.rules as Array<Record<string, unknown>>).map((r) => (r && typeof r === "object" ? { ...r, disabled: undefined } : r)) : params?.rules;
		policy = validatePolicy({ rules: rules as never, advisories: (Array.isArray(params?.advisories) ? params.advisories : []) as string[] });
	} catch (error) {
		if (error instanceof PolicyError) throw new ReviewError(`the policy is invalid: ${error.message}`);
		throw error;
	}
	const catchAll = policy.rules.find(isCatchAllDeny);
	if (catchAll)
		throw new ReviewError(
			`the policy is invalid: ${ruleLine(catchAll)} denies every connection, and a matching deny wins over every allow, so it would also block the allowed targets. Remove it: what no rule allows is already denied.`,
		);
	if (ghidraAllowed(policy)) {
		// The caller probed the server just before (docs/DESIGN.md §8.2); this reads that result.
		const available = ghidraAvailability();
		if (!available.ok) throw new ReviewError(`ghidra.use cannot be approved: ${available.reason}. Remove the ghidra.use rule, or tell the user what to start.`);
	}
	if (browserAllowed(policy)) {
		const available = browserAvailability();
		if (!available.ok) throw new ReviewError(`browser.use cannot be approved: ${available.reason}. Remove the browser.use rule, or tell the user what to install.`);
	}
	const previous = getPolicy(db, run.id);
	if (previous) {
		// What the user switched off stays off when the same rule or advisory is proposed again.
		const key = (r: PolicyRule) => ruleLine({ ...r, id: "", disabled: false });
		const off = new Set(previous.policy.rules.filter((r) => r.disabled).map(key));
		for (const r of policy.rules) if (off.has(key(r))) r.disabled = true;
		policy.advisories_off = previous.policy.advisories_off.filter((a) => policy.advisories.includes(a));
	}
	const tunnelNotes = needsInspection(policy)
		? tunnelPatched()
			? sshBlockedByHttpRules(policy).map((l) => `Warning: ${l}`)
			: ["Warning: with HTTP inspection on, this installation refuses SSH and every other protocol the proxy cannot read, for every host (run npm run patch-srt to let SSH reach hosts without HTTP rules)."]
		: [];
	const version = (previous?.version ?? 0) + 1;
	const diff = previous ? diffPolicy(previous.policy, policy) : undefined;
	const body = [
		`Purpose: ${reason}`,
		...(diff
			? ["", `Changes from version ${previous!.version}:`, ...diff.added.map((l) => `  + ${l}`), ...diff.removed.map((l) => `  - ${l}`), ...(diff.added.length + diff.removed.length ? [] : ["  (no rule changes)"])]
			: []),
		"",
		renderPolicy(policy),
		...(tunnelNotes.length ? ["", ...tunnelNotes] : []),
		"",
		POLICY_QUESTION,
	].join("\n");
	return createRequest(db, {
		runId: run.id,
		kind: "policy",
		askedBy,
		title: `Rules of engagement for run #${run.id} (version ${version})`,
		body,
		payload: { policy, reason, version, warnings: tunnelNotes.map((n) => n.replace(/^Warning: /, "")), options: ["Approve", "Reject"] },
	});
}

/**
 * Act on the user's answer to a policy request, once: an approval becomes the next policy version.
 * Returns what the asking tool tells the model.
 */
export function applyPolicyAnswer(db: Db, requestId: number): Record<string, unknown> {
	const req = getRequest(db, requestId);
	if (!req || req.kind !== "policy") throw new ReviewError(`request #${requestId} is not a policy request`);
	const previous = getPolicy(db, req.run_id);
	const inForce = previous ? `version ${previous.version}` : "none (all connections are refused)";
	if (req.state === "pending") return { approved: false, pending: true, request_id: req.id, in_force: inForce };
	const approved = req.state === "answered" && req.answer?.approved === true;
	// Answered by auto mode's reviewer (docs/DESIGN.md §36): said to the one who asked, with its reason.
	const auto = req.via === "auto";
	const byAuto = auto ? { answered_by: "auto mode's reviewer, in the place of the user, who did not answer", ...(req.answer?.reason ? { reason: String(req.answer.reason) } : {}) } : {};
	if (req.payload.applied) return { approved, request_id: req.id, in_force: inForce, ...(req.payload.saved_version ? { version: req.payload.saved_version } : {}) };
	if (!approved) {
		const feedback = String(req.answer?.feedback ?? req.answer?.reason ?? "").trim();
		addEvent(db, req.run_id, "policy_rejected", auto ? "auto" : "user", `policy draft v${req.payload.version} rejected${auto ? " by auto mode" : ""}${feedback ? `: ${truncate(feedback, 200)}` : ""}`);
		markApplied(db, req.id);
		return {
			approved: false,
			feedback: feedback || "(no feedback given)",
			...byAuto,
			in_force: inForce,
			next: auto
				? "Nothing changed. Request the rules again without what the feedback names; do not request the same rules again."
				: "Nothing changed. Revise the rules with the user's feedback and call security_request_policy_approval again, or ask the user what they want.",
		};
	}
	const policy = req.payload.policy as Policy;
	const saved = savePolicy(db, req.run_id, policy, String(req.payload.reason), { method: `request:${req.via ?? "unknown"}`, at: req.answered_at ?? nowIso(), digest: req.digest });
	db.prepare("UPDATE user_requests SET payload = json_set(payload, '$.applied', 1, '$.saved_version', ?) WHERE id = ?").run(saved, req.id);
	return {
		approved: true,
		version: saved,
		...byAuto,
		policy: renderPolicy(policy),
		...(req.payload.warnings?.length ? { warnings: req.payload.warnings } : {}),
		next: "The policy is in force for every command of this run.",
	};
}

/** Record an answer given outside the wrapper (the form shown by the plugin). */
export function settle(db: Db, id: number, answer: unknown, via: string): UserRequest {
	answerRequest(db, id, answer, via);
	return getRequest(db, id)!;
}
