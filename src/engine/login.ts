// The user's own login (docs/DESIGN.md §26.7): the request that asks for it, the questions shown while
// the window is open, and what the planner or the front session is told afterwards. The window itself
// is opened by the sandbox host of the run (src/sidecar/host.ts, src/browser/login.ts).
import { relative } from "node:path";
import { loginBrowserAvailability } from "../browser/install.ts";
import { LOGIN_NAME, type LoginCheck, loginPlacement, type LoginResult } from "../browser/login.ts";
import type { Db } from "../core/db.ts";
import type { AskWeb } from "../core/asks.ts";
import { createRequest, pendingRequests, type UserRequest } from "../core/ext.ts";
import { loginsDir } from "../core/overview.ts";
import { getEnforcement, getPolicy } from "../core/policy-store.ts";
import { addEvent, ReviewError, type RunRow, truncate } from "../core/store.ts";
import { browserAllowed } from "../policy/policy.ts";
import { attributionPatched } from "../sandbox/runtime.ts";

export interface LoginParams {
	name: string;
	url: string;
	reason: string;
	check_url?: string;
}

/** The answers of the request that opens the window. */
export const LOGIN_OPEN_OBSERVE = "Open, and let other hosts through for this login";
export const LOGIN_OPEN_RULES = "Open with the policy's rules only";
export const LOGIN_OPEN = "Open the window";
export const LOGIN_DECLINE = "Do not open";

/** The answers while the window is open. Any other text is a problem the user reports. */
export const LOGIN_DONE = "Done";
export const LOGIN_CANCEL = "Cancel";
export const LOGIN_REPORT = "Report a problem";

/** The answers when the logged-in check failed. */
export const CHECK_RETRY = "Back to the window";
export const CHECK_SAVE = "Save anyway";
export const CHECK_CANCEL = "Cancel the login";

/** Whether an answer to the request opens the window, and whether hosts no rule covers are let through. */
export function loginConsent(choice: unknown): { open: boolean; observe: boolean } {
	const c = String(choice ?? "").trim();
	if (c === LOGIN_OPEN_OBSERVE) return { open: true, observe: true };
	if (c === LOGIN_OPEN_RULES || c === LOGIN_OPEN) return { open: true, observe: false };
	return { open: false, observe: false };
}

/** Check the parameters of a login request. Throws ReviewError with what to fix. */
export function checkLoginParams(params: { name?: unknown; url?: unknown; reason?: unknown; check_url?: unknown }): LoginParams {
	const name = String(params?.name ?? "").trim();
	const url = String(params?.url ?? "").trim();
	const reason = String(params?.reason ?? "").trim();
	const checkUrl = String(params?.check_url ?? "").trim();
	if (!LOGIN_NAME.test(name)) throw new ReviewError("name must be 1-40 letters, digits, '-' or '_', starting with a letter or digit");
	if (!/^https?:\/\//i.test(url)) throw new ReviewError("url must start with http:// or https://");
	if (checkUrl && !/^https?:\/\//i.test(checkUrl)) throw new ReviewError("check_url must start with http:// or https://");
	if (reason.length < 3) throw new ReviewError("reason is required: which account to log in with and what for");
	return { name, url, reason, ...(checkUrl ? { check_url: checkUrl } : {}) };
}

export interface LoginEnv {
	cwd: string;
	runDir: string;
	channel: "chromium" | "chrome";
	timeoutMinutes: number;
	/** Tests: the login browser counts as available. */
	available?: boolean;
}

/**
 * Check a login request and record it as a request for the user, whose answer opens the window.
 * Throws ReviewError when it cannot be asked for.
 */
export function draftLoginRequest(db: Db, run: RunRow, raw: { name?: unknown; url?: unknown; reason?: unknown; check_url?: unknown }, askedBy: "front" | "planner", env: LoginEnv): UserRequest {
	const pv = getPolicy(db, run.id);
	if (!browserAllowed(pv?.policy)) throw new ReviewError("the policy does not allow the browser; request an allow browser.use rule with security_request_policy_approval first");
	const params = checkLoginParams(raw);
	const available = env.available ? { ok: true as const } : loginBrowserAvailability(env.channel);
	if (!available.ok)
		throw new ReviewError(`the login browser is not available: ${available.reason}.${askedBy === "planner" ? " Ask the user with security_request_user_decision how to provide the session instead." : " Tell the user."}`);
	const disabled = getEnforcement(db, run.id)?.sandbox === "disabled";
	const placement = loginPlacement(env.channel, !disabled);
	if (placement.where === "refused") throw new ReviewError(`the login window cannot be opened: ${placement.reason}. Tell the user.`);
	const open = pendingRequests(db, run.id).filter((r) => r.kind === "login");
	const same = open.find((r) => (r.payload.params as LoginParams | undefined)?.name === params.name);
	if (same) throw new ReviewError(`login request #${same.id} for "${params.name}" already waits for the user; the result is told when it ends. Do not ask again until then.`);
	if (open.length >= 3) throw new ReviewError(`${open.length} login requests already wait for the user; do not ask for more until they are answered`);
	const canObserve = !disabled && attributionPatched();
	const stateFile = relative(env.cwd, `${loginsDir(env.runDir)}/${params.name}.json`);
	const question = [
		`Purpose: ${params.reason}`,
		`Login page: ${params.url}`,
		...(params.check_url ? [`Check page: ${params.check_url}`] : []),
		"",
		"A browser window will open on this machine for you to log in. Only you control it; the model cannot.",
		disabled
			? "This run has no sandbox: the window's connections are not restricted."
			: placement.where === "sandbox"
				? `The window runs inside the OS sandbox, like the workers' browser. Its connections follow policy v${pv!.version}.`
				: `The window runs outside the OS sandbox. Its connections go through the sandbox proxy and follow policy v${pv!.version}.`,
		...(canObserve
			? [
					"A login often passes through hosts the policy does not cover (an identity provider, CDNs for scripts and fonts):",
					`- ${LOGIN_OPEN_OBSERVE}: for this window only, such hosts are let through and recorded. Hosts a deny rule names stay refused. The page's scripts can then reach any other host from this machine, as in your own browser. Afterwards the planner gets the list (hosts and ports only) and asks you once to approve the ones workers need.`,
					`- ${LOGIN_OPEN_RULES}: such hosts are refused; the login may not complete.`,
				]
			: disabled
				? []
				: ["Hosts the policy does not allow (for example an identity provider) are refused."]),
		...(params.check_url ? [`After you choose Done, the window opens ${params.check_url} to check that the session is logged in; if it is not, you can go back to the window.`] : []),
		`When you have logged in, choose Done in the next question. opencode-security saves the cookies and storage to ${stateFile} for the workers and closes the window. It closes on its own after ${env.timeoutMinutes} min.`,
		"",
		"Open the login window?",
	].join("\n");
	const options = canObserve ? [LOGIN_OPEN_OBSERVE, LOGIN_OPEN_RULES, LOGIN_DECLINE] : [LOGIN_OPEN, LOGIN_DECLINE];
	const descriptions = canObserve
		? ["Hosts no rule covers are let through for this window only and recorded", "Such hosts are refused; the login may not complete", "Nothing is opened"]
		: ["Its connections follow the rules in force", "Nothing is opened"];
	return createRequest(db, {
		runId: run.id,
		kind: "login",
		askedBy,
		title: `Log in as "${params.name}" at ${truncate(params.url, 80)}`,
		body: question,
		payload: { params, question, options, descriptions, state_file: stateFile },
	});
}

/** What was asked, repeated in the questions shown while the window is open: the user may no longer remember which account. */
export function requestedText(params: LoginParams, stateFile: string): string {
	return [
		`Account and purpose: ${params.reason}`,
		`Login page: ${params.url}`,
		...(params.check_url ? [`Check page: ${params.check_url} (opened after Done)`] : []),
		`Saved as: ${params.name} (${stateFile})`,
	].join("\n");
}

/** The question while the window is open. */
export function waitQuestion(params: LoginParams, stateFile: string, timeoutMinutes: number): { title: string; body: string; options: string[]; descriptions: string[]; web: AskWeb } {
	return {
		title: `Log in as "${params.name}" in the browser window`,
		body: `${requestedText(params, stateFile)}\n\nLog in in the browser window that opened. Choose ${LOGIN_DONE} when the logged-in page is shown, or ${LOGIN_CANCEL} to close the window without saving. When the login failed (for example the site answered 429 Too Many Requests), type what happened instead: the window closes without saving and the planner is told. The window closes on its own after ${timeoutMinutes} min.`,
		options: [LOGIN_DONE, LOGIN_CANCEL, LOGIN_REPORT],
		descriptions: ["The cookies and storage are saved for the workers", "Close the window without saving", "Better: type what happened instead of choosing this"],
		// The web UI's question window: the problem is typed after choosing it, and its text is the answer.
		web: {
			who: "Login",
			lead: "Choose Done when the logged-in page is shown. The cookies and storage are then saved for the workers.",
			text: "",
			facts: [
				["Account", params.reason],
				["Login page", params.url],
			],
			note: `When the login failed, report the problem: the window closes without saving and the planner is told. The window closes on its own after ${timeoutMinutes} min.`,
			labels: [LOGIN_DONE, LOGIN_CANCEL, "Report a problem…"],
			descriptions: [],
			feedback: { choice: 2, prompt: "What happened? (passed to the planner)", required: true },
		},
	};
}

/** What the window asks for, from the answer to the question while it is open. */
export function waitAnswer(req: UserRequest | undefined): boolean | { message: string } {
	if (!req || req.state !== "answered") return false;
	const choice = String(req.answer?.choice ?? "").trim();
	if (choice === LOGIN_DONE) return true;
	if (choice === LOGIN_CANCEL || !choice) return false;
	return { message: choice === LOGIN_REPORT ? "the user reported a problem without saying what it was" : choice };
}

/** The question when the logged-in check failed. */
export function checkQuestion(params: LoginParams, stateFile: string, check: LoginCheck): { title: string; body: string; options: string[]; descriptions: string[]; web: AskWeb } {
	return {
		title: `"${params.name}" does not look logged in`,
		body: [
			`The page only a logged-in user can open (${check.url}) ${check.final_url ? `ended at ${check.final_url}${check.title ? ` ("${check.title}")` : ""}` : "could not be read (was the window closed?)"}.`,
			"A state saved now would most likely be a session that is not logged in, and workers could not use it.",
			"",
			requestedText(params, stateFile),
		].join("\n"),
		options: [CHECK_RETRY, CHECK_SAVE, CHECK_CANCEL],
		descriptions: ["Log in, then choose Done again", "Save what the window has now", "Close the window without saving"],
		web: {
			who: "Login",
			lead: "A state saved now would most likely be a session that is not logged in, and workers could not use it.",
			text: "",
			facts: [
				["Check page", check.url],
				["Ended at", check.final_url ? `${check.final_url}${check.title ? ` ("${check.title}")` : ""}` : "could not be read (was the window closed?)"],
			],
			labels: [CHECK_RETRY, CHECK_SAVE, "Cancel"],
			descriptions: [],
		},
	};
}

export function checkAnswer(req: UserRequest | undefined): "retry" | "save" | "cancel" {
	const choice = req?.state === "answered" ? String(req.answer?.choice ?? "").trim() : "";
	return choice === CHECK_RETRY ? "retry" : choice === CHECK_SAVE ? "save" : "cancel";
}

const target = (o: { host: string; port?: number }) => `${o.host}${o.port !== undefined ? `:${o.port}` : ""}`;

/**
 * Record what the window ended with and say it to the one who asked: the front session's tool result,
 * or (summary) the notice of the planner's next round.
 */
export function recordLogin(db: Db, runId: number, params: LoginParams, result: LoginResult, opts: { cwd: string; observe: boolean; canObserve: boolean; disabled: boolean }): Record<string, unknown> {
	const { name, url } = params;
	const cookies = result.cookies.map((c) => `${c.domain} (${c.count})`).join(", ") || "none";
	const check = result.check;
	// Right after the name: an event's summary is cut at 300 characters, and the run state reads the check from it.
	const checkText = check ? (check.passed ? ", logged-in check passed" : `, logged-in check FAILED (ended at ${check.final_url || "an unreadable page"})`) : "";
	const observedText = opts.observe ? `; hosts outside the policy were let through for this window only (the user's choice): ${result.observed.length ? result.observed.map(target).join(", ") : "none reached"}` : "";
	addEvent(
		db,
		runId,
		result.saved ? "user_login" : "user_login_failed",
		"user",
		result.saved
			? `login "${name}" at ${url} saved${checkText}: cookies ${cookies}, ${result.origins} origin(s) with storage${result.refused.length ? `; refused: ${result.refused.length}` : ""}; the window ran ${opts.disabled ? "without a sandbox" : result.placement === "sandbox" ? "inside the OS sandbox" : "outside the OS sandbox, with the rules applied through its proxy setting"}${observedText}`
			: `login "${name}" not saved: ${result.note ?? ""}${checkText.replace(/^, /, "; ")}${observedText}`,
	);
	return {
		saved: result.saved,
		...(check ? { logged_in: check.passed, check } : result.saved ? { logged_in: "not checked (no check_url)" } : {}),
		...(result.file ? { state_file: relative(opts.cwd, result.file) } : {}),
		cookies: result.cookies,
		storage_origins: result.origins,
		refused: result.refused.slice(0, 10),
		...(opts.observe
			? {
					observed_hosts: result.observed.slice(0, 60).map((o) => ({
						host: o.host,
						...(o.port !== undefined ? { port: o.port } : {}),
						count: o.count,
						...(o.requestsOnly ? { note: "the policy allows connecting; some requests (method or path) were outside its HTTP rules" } : {}),
					})),
					...(result.observed.length > 60 ? { observed_hosts_omitted: result.observed.length - 60 } : {}),
				}
			: {}),
		...(result.note ? { note: result.note } : {}),
		next: [
			!result.saved
				? "Nothing was saved. Ask the user how to continue."
				: check && !check.passed
					? "The state was saved at the user's choice, but the logged-in check FAILED: it is most likely not a logged-in session. Do not rely on it; tell the user, and ask for the login again when they are ready."
					: check
						? "Workers see this login in security_get_assignment (user_logins). Mention it in the intents that need it."
						: "Workers see this login in security_get_assignment (user_logins). It was not checked: no check_url was given, so whether the session is logged in is unknown until a worker loads it.",
			...(opts.observe && result.observed.length
				? [
						"observed_hosts were reachable for the login window only; workers are still refused there. If workers must reach some of them to use this login (the identity provider when the session is renewed, hosts serving the application's scripts or API), add them all in ONE security_request_policy_approval call now (allow net.connect with host and ports), so the user approves once. Leave out hosts that only serve analytics, ads or fonts.",
					]
				: []),
			...(!opts.observe && result.refused.length
				? [
						opts.canObserve
							? "Hosts were refused during the login. If it did not complete, ask for the login again and say in reason that letting other hosts through shows every host the login needs in one pass; do not add hosts one refusal at a time."
							: "Hosts were refused during the login. If it did not complete, request the refused hosts it needs with security_request_policy_approval, then ask for the login again.",
					]
				: []),
		].join(" "),
	};
}

/** The planner's notice about its login request, from what the window ended with. */
export function loginNotice(requestId: number, params: LoginParams, result: Record<string, unknown>, byUser = false): string {
	const yourRequest = byUser ? `The login request #${requestId} the user made through their own session` : `Your login request #${requestId}`;
	const check = result.check as LoginCheck | undefined;
	if (result.away)
		return `${yourRequest} ("${params.name}") was not answered: ${truncate(String(result.note ?? ""), 300)} The saved logins are unchanged. Do not ask the user about it again until you are told they are back. Go on with work that needs no login of the user, and look for other ways to a session (accounts in the repository, self-registration).`;
	if (result.saved === true) {
		const hosts = ((result.observed_hosts ?? []) as Array<{ host: string; port?: number }>).slice(0, 30).map(target);
		const refused = (result.refused ?? []) as string[];
		return `The user logged in for ${byUser ? `the login request #${requestId} they made through their own session` : `your request #${requestId}`}: login "${params.name}" is saved (${result.state_file}). ${
			check
				? check.passed
					? `The logged-in check passed (${check.url}).`
					: `The logged-in check FAILED: ${check.url} ended at ${check.final_url || "an unreadable page"}, and the user chose to save anyway. It is most likely not a logged-in session.`
				: "It was not checked (no check_url): whether the session is logged in is unknown until a worker loads it."
		}${hosts.length ? ` Hosts outside the policy the login window reached (workers are still refused there): ${hosts.join(", ")}. Request the ones workers need in one security_request_policy_approval call.` : ""}${
			refused.length ? ` Refused during the login: ${truncate(refused.join("; "), 300)}.` : ""
		}`;
	}
	return `${yourRequest} ("${params.name}") ended without a saved login: ${truncate(String(result.note ?? "nothing was saved"), 600)}.${
		check && !check.passed ? ` The logged-in check failed: ${check.url} ended at ${check.final_url || "an unreadable page"}.` : ""
	} The saved logins are unchanged: do not dispatch work to check them, and do not ask for the same login again at once. Go on with work that does not need it, or ask the user with security_request_user_decision how to go on.`;
}
