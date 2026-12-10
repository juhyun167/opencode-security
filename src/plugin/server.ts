// opencode-security: the opencode server plugin (docs/DESIGN.md §4). It registers the agents, the
// security_* tools, the /security-review command, and the hooks that bind sessions to a run and
// enforce its policy; the run itself is driven by the engine (src/engine/engine.ts).
import { Plugin, type PluginContext } from "@opencode/plugin";
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { zodToJsonSchema } from "zod-to-json-schema";
import { type CatalogModel, loadConfigFor, modelProblem, parseModel, roleModel, type SecurityConfig } from "../config.ts";
import { collectReport } from "../report/collect.ts";
import { type Complete, consolidate } from "../report/consolidate.ts";
import { REPORT_MARKER, renderConsolidatedReport } from "../report/render.ts";
import { ActivityRecorder, insertActivity } from "../core/activity.ts";
import type { AskWeb } from "../core/asks.ts";
import { type Db, DbHandle } from "../core/db.ts";
import { answerRequest, cancelRequest, cancelSystemRequests, createRequest, requestsToShow, frontSession, ownSessions, getBinding, getRequest, liveBinding, clientAttached, heartbeat, pendingRequests, takeInbox, type UserRequest, wrapperAttached } from "../core/ext.ts";
import { footerText } from "../core/footer.ts";
import { controlDir, dataDir, dbPathOf, recordFiles, runDirOf } from "../core/paths.ts";
import { deleteRun, deletionPreview } from "../core/runs.ts";
import { getEnforcement, getPolicy } from "../core/policy-store.ts";
import { countOpenGoals, getLiveRun, getRun, getRunLanguage, getScope, intentCounts, isLive, isPaused, latestEndedRun, listGoals, listRuns, pendingContinuation, ReviewError, type RunRow, severityCounts, truncate } from "../core/store.ts";
import { Engine, type EngineHost, type ModelRef, SANDBOX_SETTING_OFF, type SidecarBinding } from "../engine/engine.ts";
import type { ToolContext } from "../mcp/tools.ts";
import { browserAllowed, ghidraAllowed, recordWriteRefusal, ruleLine } from "../policy/policy.ts";
import { ghidraAvailability, refreshGhidra } from "../ghidra/client.ts";
import { GHIDRA_DIR_NAME } from "../ghidra/store.ts";
import { closePrograms, ghidraCall, ghidraClose, ghidraOpen, ghidraReference, type GhidraToolDeps, GHIDRA_TOOL_NAMES, releaseSession } from "../ghidra/tool.ts";
import { recordBlock } from "../core/policy-store.ts";
import { MODEL_RETRIES, retryDecision } from "../engine/retry.ts";
import { currentWebServer, startWeb, stopWeb } from "../web/host.ts";
import { accessLinks, LINK_NOTE, linksText } from "../web/instance.ts";
import type { WebServer } from "../web/server.ts";
import { loginsDir, renderOverviewText } from "../core/overview.ts";
import { type RpcState, SecurityRpc } from "../rpc.ts";
import { browserAvailability } from "../browser/install.ts";
import { browserRequest, loginRequest } from "../sidecar/client.ts";
import { type LoginCheck, type LoginResult, userLogin } from "../browser/login.ts";
import { checkAnswer, checkQuestion, loginConsent, type LoginParams, recordLogin, waitAnswer, waitQuestion } from "../engine/login.ts";
import { webToolRefusal } from "../policy/web-guard.ts";
import { type BrowserState, frontPrompt, type GhidraState, plannerPrompt, workerPrompt } from "../prompts.ts";
import { attributionPatched, resolveUpstream } from "../sandbox/runtime.ts";
import { launcherPath, removeBinding, socketPath, writeBinding, writeLauncher } from "../sidecar/launcher.ts";
import { accessOf, callTool, type CallContext, frontPhase, SECURITY_TOOLS, TOOL_PREFIX, toolsFor } from "../tools/registry.ts";

export const FRONT_AGENT = "security-review";
export const PLANNER_AGENT = "security-planner";
export const WORKER_AGENT = "security-worker";
const REPORT_AGENT = "security-report";
const COMMAND = "security-review";
/** The color of the security review agent in the terminal UI. */
const AGENT_COLOR = "#e5484d";
const NAMESPACE = "security";
const HOST_ENTRY = join(dirname(fileURLToPath(import.meta.url)), "..", "sidecar", "host.ts");
const USAGE = "Usage: /security-review [--auto] <request> | pause | resume [message] | continue <message> | stop [keep | delete] | delete <run> | auto [on | off] | status | report | web [stop]. In the terminal UI the control panel opens with its key (ctrl+] unless panelShortcut says otherwise) or from the command palette (ctrl+p): Security review: control panel.";
const CONSOLIDATED_REPORT_FILE = "security-review.md";

/** Built-in tools each role keeps; every other tool is taken from the session's requests. */
const BUILTIN: Record<"front" | "planner" | "worker", readonly string[]> = {
	front: ["read", "grep", "glob", "shell", "websearch", "webfetch"],
	planner: ["read", "grep", "glob"],
	worker: ["read", "grep", "glob", "shell", "write"],
};
const WEB_TOOLS = ["websearch", "webfetch"];

/** Names the activity record (and so the web UI) uses for opencode's tools. */
const ACTIVITY_NAME: Record<string, string> = { shell: "bash", glob: "find", [`${TOOL_PREFIX}ask_user`]: "ask_user_question", [`${TOOL_PREFIX}browser`]: "browser", ...Object.fromEntries(GHIDRA_TOOL_NAMES.map((n) => [`${TOOL_PREFIX}${n}`, n])) };
const activityName = (tool: string) => ACTIVITY_NAME[tool] ?? tool;

function findNode(): string {
	if (process.env.OPENCODE_SECURITY_NODE) return process.env.OPENCODE_SECURITY_NODE;
	try {
		return execFileSync("/bin/sh", ["-c", "command -v node"], { encoding: "utf8" }).trim() || "node";
	} catch {
		return "node";
	}
}

function slim(schema: any): any {
	if (Array.isArray(schema)) return schema.map(slim);
	if (!schema || typeof schema !== "object") return schema;
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(schema)) {
		if (key === "$schema" || (key === "additionalProperties" && value === false) || (key === "exclusiveMinimum" && value === 0)) continue;
		out[key] = key === "properties" && value && typeof value === "object" ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, slim(v)])) : slim(value);
	}
	return out;
}

export default Plugin.define({
	id: "opencode-security",
	setup: async (ctx: PluginContext) => {
		const cwd = ctx.location.directory;
		const node = findNode();
		let config: SecurityConfig = loadConfigFor(cwd).config;
		// The connection follows the file: when the user removes .opencode-security/ (or another
		// database takes its place), recordsRemoved ends what this process was doing for the old one.
		let recordsRemoved = () => {};
		const records = new DbHandle(dbPathOf(cwd), {
			prepare: () => {
				mkdirSync(dataDir(cwd), { recursive: true });
				const ignore = join(dataDir(cwd), ".gitignore");
				if (!existsSync(ignore)) writeFileSync(ignore, "# opencode-security review records and artifacts\n*\n");
			},
			onReplaced: () => recordsRemoved(),
		});
		const database = (): Db => records.get()!;
		const maybeDb = (): Db | undefined => records.peek();
		const log = (message: string) => {
			try {
				mkdirSync(dataDir(cwd), { recursive: true });
				writeFileSync(join(dataDir(cwd), "plugin.log"), `${new Date().toISOString()} ${message}\n`, { flag: "a" });
			} catch {
				// logging never disturbs a run
			}
		};

		const browserState = (): BrowserState => {
			const a = browserAvailability();
			return a.ok ? { available: true } : { available: false, reason: a.reason };
		};

		// ── Ghidra ────────────────────────────────────────────────────
		// The server is the user's; it is only probed (docs/DESIGN.md §8.2). Prompts read the last result.
		const probeGhidra = () => refreshGhidra(config.ghidraServer);
		void probeGhidra().then((a) => log(a.ok ? `ghidra: GhidraMCP ${a.health.version} (Ghidra ${a.health.ghidraVersion ?? "?"}), ${a.endpoints.length} endpoints` : `ghidra: ${a.reason}`));
		const ghidraState = (): GhidraState => {
			void probeGhidra();
			const a = ghidraAvailability();
			return a.ok ? { available: true } : { available: false, reason: a.reason };
		};
		/** A worker session ended: programs nobody of this process holds are saved and closed. */
		const releaseGhidra = (sessionId: string) => {
			const free = releaseSession(sessionId);
			const a = ghidraAvailability();
			if (free.length && a.ok) void closePrograms(a.server, free).then((failed) => failed.length && log(`ghidra close: ${failed.join("; ")}`));
		};
		const ghidraTools = (d: Db, binding: { run_id: number; intent_id?: number | null }, sessionId: string, artifactDir: string | undefined, signal?: AbortSignal): CallContext["ghidra"] => {
			const deps: GhidraToolDeps = {
				server: probeGhidra,
				refusal: () => {
					const pv = getPolicy(d, binding.run_id);
					if (ghidraAllowed(pv?.policy)) return undefined;
					const reason = pv ? `Ghidra is not allowed by policy v${pv.version} (no active allow ghidra.use rule)` : "no approved policy yet";
					try {
						recordBlock(d, { runId: binding.run_id, ...(binding.intent_id ? { intentId: binding.intent_id } : {}), actor: "worker", action: "ghidra.use", target: "ghidra", ...(pv ? { policyVersion: pv.version } : {}), reason });
					} catch {
						// recording never turns a refusal into an allow
					}
					return reason;
				},
				cwd,
				storeDir: join(dataDir(cwd), GHIDRA_DIR_NAME, "store"),
				artifactDir: artifactDir ?? join(dataDir(cwd), GHIDRA_DIR_NAME, "output"),
				callTimeoutSeconds: config.ghidraCallTimeoutSeconds,
				sessionId,
				...(signal ? { signal } : {}),
			};
			return { open: (a) => ghidraOpen(deps, a), reference: (a) => ghidraReference(deps, a), call: (a) => ghidraCall(deps, a), close: (a) => ghidraClose(deps, a) };
		};

		// ── sandbox hosts ─────────────────────────────────────────────
		const hosts = new Map<string, ChildProcess>();
		/** The settings each host was started with: a host whose settings changed is started again (resume after a pause). */
		const hostInputs = new Map<string, string>();
		const inputsOf = (binding: SidecarBinding) =>
			JSON.stringify([
				binding.sandbox,
				browserState().available,
				config.browserCommandTimeoutSeconds,
				config.browserIdleTimeoutSeconds,
				resolveUpstream(process.env, config.upstreamProxy).upstream ?? null,
				config.sandboxBwrapPath ?? null,
				config.targetCaCerts,
			]);
		const spawnHost = (binding: SidecarBinding, socket: string): Promise<string | undefined> =>
			new Promise((resolve) => {
				hostInputs.set(binding.sessionId, inputsOf(binding));
				const file = join(controlDir(cwd), "hosts", `${binding.sessionId}.json`);
				mkdirSync(dirname(file), { recursive: true });
				const up = resolveUpstream(process.env, config.upstreamProxy);
				writeFileSync(
					file,
					JSON.stringify({
						...binding,
						socket,
						parentPid: process.pid,
						...(browserState().available ? { browser: { commandTimeoutSeconds: config.browserCommandTimeoutSeconds, idleTimeoutSeconds: config.browserIdleTimeoutSeconds } } : {}),
						...(up.upstream ? { upstreamProxy: up.upstream } : {}),
						...(config.sandboxBwrapPath ? { bwrapPath: config.sandboxBwrapPath } : {}),
						...(config.targetCaCerts.length ? { targetCaCerts: config.targetCaCerts } : {}),
					}),
				);
				const child = spawn(node, ["--no-warnings", HOST_ENTRY, file], { stdio: ["pipe", "pipe", "ignore"], cwd });
				hosts.set(binding.sessionId, child);
				let out = "";
				let settled = false;
				const done = (failure: string | undefined) => {
					if (settled) return;
					settled = true;
					clearTimeout(timer);
					resolve(failure);
				};
				const timer = setTimeout(() => done("the sandbox host did not start within 30 s"), 30_000);
				child.stdout?.on("data", (d: Buffer) => {
					out += d.toString("utf8");
					const nl = out.indexOf("\n");
					if (nl < 0) return;
					try {
						const ready = JSON.parse(out.slice(0, nl)) as { ready?: boolean; failure?: string };
						done(ready.failure);
					} catch {
						done("the sandbox host answered with something else than its ready line");
					}
				});
				child.on("error", (error) => done(`the sandbox host could not be started with ${node} (${error.message}); it needs Node 22.19 or newer`));
				child.on("exit", (code) => {
					if (hosts.get(binding.sessionId) === child) hosts.delete(binding.sessionId);
					done(`the sandbox host exited (code ${code})`);
				});
			});
		const stopHost = (sessionId: string) => {
			const child = hosts.get(sessionId);
			hosts.delete(sessionId);
			hostInputs.delete(sessionId);
			try {
				child?.kill("SIGTERM");
			} catch {
				// already gone
			}
			removeBinding(cwd, sessionId);
			rmSync(join(controlDir(cwd), "hosts", `${sessionId}.json`), { force: true });
		};
		/** Whether the sandbox works on this machine, tried with a host of its own. */
		const probeSandbox = async (): Promise<string | undefined> => {
			const id = `probe-${process.pid}-${Date.now()}`;
			const failure = await spawnHost({ sessionId: id, runId: 0, actor: "planner", db: dbPathOf(cwd), cwd, sandbox: "enforced" }, socketPath(cwd, id));
			stopHost(id);
			return failure;
		};

		// ── the front session's hold ──────────────────────────────────
		// While a terminal wrapper is attached, the front session's turn stays open during the run, so
		// `opencode run` lasts as long as the review (docs/DESIGN.md §4.7).
		const holds = new Map<string, () => void>();
		/** Planner and worker sessions the engine started or prompted: stopped when the records are removed. */
		const engineSessions = new Set<string>();
		const release = (sessionId: string) => {
			const r = holds.get(sessionId);
			holds.delete(sessionId);
			r?.();
		};

		// ── engine ────────────────────────────────────────────────────
		const host: EngineHost = {
			createSession: async ({ role, title, model }) => {
				// The model is always named: a session without one would use opencode's default provider.
				if (!model) throw new Error("no model is known for the session (set plannerModel and workerModel in opencode-security.json)");
				const session = await ctx.session.create({ agent: role === "planner" ? PLANNER_AGENT : WORKER_AGENT, title, model });
				await ctx.session.update({ sessionID: session.id, archived: true }).catch(() => {});
				// What opencode recorded for the session, so the model and thinking level in use can be checked afterwards.
				const got = (session.model ?? model) as ModelRef;
				log(`${role} session ${session.id}: ${got.providerID}/${got.id}${got.variant ? `#${got.variant}` : ""}`);
				engineSessions.add(session.id as string);
				return session.id as string;
			},
			prompt: async (sessionId, text) => {
				engineSessions.add(sessionId);
				await ctx.session.prompt({ sessionID: sessionId, text });
			},
			interrupt: async (sessionId) => {
				await ctx.session.interrupt({ sessionID: sessionId });
			},
			notifyFront: async (sessionId, text) => {
				await ctx.session.synthetic({ sessionID: sessionId, text, description: "opencode-security" });
				release(sessionId);
			},
			frontModel: async (sessionId) => {
				const session = await ctx.session.get({ sessionID: sessionId }).catch(() => undefined);
				const m = session?.model as ModelRef | undefined;
				return m?.providerID && m.id ? { providerID: m.providerID, id: m.id, ...(m.variant ? { variant: m.variant } : {}) } : undefined;
			},
			startSidecar: async (binding) => {
				const socket = socketPath(cwd, binding.sessionId);
				// The front session's host lives as long as the run: when opencode-security.json changed what it
				// was started with (the sandbox, the proxy, the browser), it starts again with the new settings.
				if (hosts.has(binding.sessionId) && hostInputs.get(binding.sessionId) !== inputsOf(binding)) {
					log(`sandbox host of ${binding.sessionId}: the settings changed, so it starts again`);
					// The old host removes its socket when it ends: the new one listens only after that.
					const old = hosts.get(binding.sessionId)!;
					const ended = new Promise<void>((resolve) => {
						if (old.exitCode !== null || old.signalCode !== null) return resolve();
						old.once("exit", () => resolve());
						setTimeout(resolve, 5000).unref?.();
					});
					stopHost(binding.sessionId);
					await ended;
				}
				if (binding.sandbox === "disabled") {
					// No sandbox, by the user's decision: commands run directly. The host only serves a worker's browser.
					removeBinding(cwd, binding.sessionId);
					if (binding.actor !== "worker" || !browserState().available || hosts.has(binding.sessionId)) return undefined;
					const failure = await spawnHost(binding, socket);
					if (failure) log(`browser host of ${binding.sessionId}: ${failure}`);
					return undefined;
				}
				writeLauncher(cwd, node);
				// The binding file first: from now on this session's commands run in the sandbox or not at all.
				writeBinding(cwd, binding.sessionId, socket);
				if (hosts.has(binding.sessionId)) return undefined;
				const failure = await spawnHost(binding, socket);
				if (failure) log(`sandbox host of ${binding.sessionId}: ${failure}`);
				return failure;
			},
			stopSidecar: stopHost,
			releaseFront: release,
			userLogin: (req) => runLogin(req),
			reloadConfig: () => {
				const loaded = loadConfigFor(cwd);
				config = loaded.config;
				for (const w of loaded.warnings) log(w);
			},
			probeSandbox: () => probeSandbox(),
			// Auto mode's reviewer (docs/DESIGN.md §36): autoModeModel, else the front session's model.
			complete: async (system, user, runId) => {
				const front = frontSession(database(), runId);
				const base = parseModel(config.autoModeModel) ?? (front ? await host.frontModel(front) : undefined);
				if (!base) throw new Error("no model is known for auto mode's reviewer (set autoModeModel in opencode-security.json)");
				return oneShot(system, user, config.autoModeThinking ? { ...base, variant: config.autoModeThinking } : base, "security review · auto mode");
			},
			log,
		};
		const engine = new Engine({ cwd, db: database, host, config: () => config });
		recordsRemoved = () => {
			log("the review records were removed (.opencode-security/ was deleted or replaced); the runs this process worked on have ended with them");
			engine.recordsRemoved();
			for (const sessionId of engineSessions) void ctx.session.interrupt({ sessionID: sessionId }).catch(() => {});
			engineSessions.clear();
			for (const sessionId of [...hosts.keys()]) stopHost(sessionId);
			for (const r of recorders.values()) r.close();
			recorders.clear();
			for (const sessionId of [...holds.keys()]) {
				void ctx.session
					.synthetic({ sessionID: sessionId, text: "[opencode-security] The review records were removed (.opencode-security/ was deleted), so the security review run ended with them. Tell the user; a new run can be started with /security-review <request>.", description: "opencode-security" })
					.catch(() => {});
				release(sessionId);
			}
		};

		// ── asking the user ───────────────────────────────────────────
		const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
		const formQuestions = (req: UserRequest) => {
			if (req.kind === "questions") return req.payload.questions as unknown[];
			const labels = (req.payload.options ?? ["Approve", "Reject"]) as string[];
			const descriptions = (req.payload.descriptions ?? []) as string[];
			return [
				{
					header: req.kind === "policy" ? `Policy v${req.payload.version}` : req.kind === "login" ? "Login" : "Decision",
					question: req.kind === "policy" ? `${req.title}\n\n${req.body}` : String(req.payload.question ?? req.body),
					options: labels.map((label, i) => ({
						label,
						description: descriptions[i] || (req.kind === "policy" ? (label === "Approve" ? "In force at once for every command of the run" : "Nothing changes; type what should change instead") : label),
					})),
				},
			];
		};
		const formAnswer = (req: UserRequest, answers: string[][]): Record<string, unknown> => {
			if (req.kind === "questions") return { answers };
			const first = (answers[0] ?? []).join(", ").trim();
			if (req.kind === "decision" || req.kind === "login") return { choice: first };
			if (first === "Approve") return { approved: true };
			return { approved: false, ...(first && first !== "Reject" ? { feedback: first } : {}) };
		};
		/** Show a request to the user and wait: through the terminal wrapper when one is attached, else as opencode's form. */
		const ask = async (req: UserRequest, call: any): Promise<UserRequest> => {
			const d = database();
			if (clientAttached(d)) {
				while (getRequest(d, req.id)?.state === "pending") {
					if (call?.signal?.aborted) break;
					if (!clientAttached(d)) break;
					await sleep(300);
				}
				const settled = getRequest(d, req.id)!;
				if (settled.state !== "pending" || req.asked_by === "planner") return settled;
				cancelRequest(d, req.id, "the client that showed the request went away before the user answered");
				return getRequest(d, req.id)!;
			}
			const question = (await ctx.tool.list()).find((t: any) => t.name === "question" || t.id === "question");
			try {
				if (!question?.execute) throw new Error("opencode's question tool is not available");
				// Auto mode (docs/DESIGN.md §36), the web UI's question window, or a terminal may answer while the
				// form is open: the first answer is taken, and the form is closed (stopping its call cancels it).
				let settled = false;
				const elsewhere = (async () => {
					while (!settled && getRequest(d, req.id)?.state === "pending") await sleep(300);
					return undefined;
				})();
				const close = new AbortController();
				const context = call ? { ...call, signal: call.signal ? AbortSignal.any([call.signal, close.signal]) : close.signal } : call;
				const form = Promise.resolve(question.execute({ questions: formQuestions(req) }, context));
				form.catch(() => {}); // answered elsewhere first: the form's own end does not matter
				const result = await Promise.race([form, elsewhere]).finally(() => (settled = true));
				if (getRequest(d, req.id)?.state !== "pending") {
					close.abort();
					return getRequest(d, req.id)!;
				}
				const answers = (result?.output?.answers ?? result?.metadata?.answers ?? []) as string[][];
				answerRequest(d, req.id, formAnswer(req, answers), "form");
			} catch (error) {
				// Dismissed, or no interactive client (opencode run cancels forms): not an answer.
				if (req.asked_by !== "planner") cancelRequest(d, req.id, error instanceof Error ? error.message : String(error));
			}
			return getRequest(d, req.id)!;
		};

		// ── the user's login window (docs/DESIGN.md §26.7) ───────────
		/**
		 * One question while the window is open. With a tool call of the front session and no terminal
		 * attached it is opencode's form; otherwise it waits in the record for the terminal, or for the
		 * front session, which is asked to present it. Unanswered after the window's own time, it is cancelled.
		 */
		const askLoginStep = async (req: UserRequest, ask: ((r: UserRequest) => Promise<UserRequest>) | undefined): Promise<UserRequest> => {
			const d = database();
			if (ask && !clientAttached(d)) return ask(req);
			if (!clientAttached(d)) await engine.announceRequest(req);
			const until = Date.now() + config.browserLoginTimeoutMinutes * 60_000;
			while (getRequest(d, req.id)?.state === "pending" && Date.now() < until) await sleep(300);
			cancelRequest(d, req.id, "nobody answered while the login window was open");
			return getRequest(d, req.id)!;
		};
		/** Logins are one at a time: a second waits until the first window is closed. */
		let loginChain: Promise<unknown> = Promise.resolve();
		const runLogin = (req: UserRequest, ask?: (r: UserRequest) => Promise<UserRequest>): Promise<Record<string, unknown>> => {
			const next = loginChain.then(() => openLogin(req, ask));
			loginChain = next.catch(() => undefined);
			return next;
		};
		const openLogin = async (req: UserRequest, ask?: (r: UserRequest) => Promise<UserRequest>): Promise<Record<string, unknown>> => {
			const d = database();
			const run = getRun(d, req.run_id);
			if (!run || !isLive(run)) throw new ReviewError("the run is no longer live");
			if (!browserAllowed(getPolicy(d, run.id)?.policy)) throw new ReviewError("the policy in force no longer allows the browser");
			const params = req.payload.params as LoginParams;
			const stateFile = String(req.payload.state_file ?? `${params.name}.json`);
			const { observe } = loginConsent(req.answer?.choice);
			const disabled = getEnforcement(d, run.id)?.sandbox === "disabled";
			const step = (q: { title: string; body: string; options: string[]; descriptions: string[]; web: AskWeb }) =>
				askLoginStep(createRequest(d, { runId: run.id, kind: "decision", askedBy: "system", title: q.title, body: q.body, payload: { question: q.body, options: q.options, descriptions: q.descriptions, web: q.web, applied: 1, login_request: req.id } }), ask);
			const handlers = {
				waitForUser: async () => waitAnswer(await step(waitQuestion(params, stateFile, config.browserLoginTimeoutMinutes))),
				onCheckFailed: async (check: LoginCheck) => checkAnswer(await step(checkQuestion(params, stateFile, check))),
			};
			const opts = {
				name: params.name,
				url: params.url,
				...(params.check_url ? { checkUrl: params.check_url } : {}),
				dir: loginsDir(runDirOf(cwd, run.id)),
				observe,
				channel: config.browserLoginChannel,
				timeoutMs: config.browserLoginTimeoutMinutes * 60_000,
			};
			log(`login "${params.name}" of run #${run.id}: opening the window (${disabled ? "no sandbox" : "through the run's sandbox host"})`);
			let result: LoginResult;
			if (disabled) result = await userLogin({ ...opts, inspect: false, node, ...handlers });
			else {
				const front = frontSession(d, run.id);
				if (!front) throw new ReviewError("the run has no front session, whose sandbox host opens the window");
				result = await loginRequest(socketPath(cwd, front), opts, handlers);
			}
			return recordLogin(d, run.id, params, result, { cwd, observe, canObserve: !disabled && attributionPatched(), disabled });
		};
		const loginContext = {
			env: (run: RunRow) => ({ cwd, runDir: runDirOf(cwd, run.id), channel: config.browserLoginChannel, timeoutMinutes: config.browserLoginTimeoutMinutes }),
			run: runLogin,
		};

		// ── agents ────────────────────────────────────────────────────
		const allow = (names: readonly string[]) => [{ action: "*", resource: "*", effect: "deny" }, ...names.map((action) => ({ action, resource: "*", effect: "allow" })), { action: "external_directory", resource: "*", effect: "allow" }];
		const securityActions = (role: "front" | "planner" | "worker") =>
			SECURITY_TOOLS.filter((t) => t.access.some((a) => (role === "front" ? a.startsWith("front:") : a === role))).map((t) => `${TOOL_PREFIX}${t.name}`);
		await ctx.agent.transform((editor: any) => {
			editor.update(FRONT_AGENT, (a: any) => {
				a.name = "Security review";
				a.description = "Scopes an authorized security review with the user and answers about its progress; started with /security-review.";
				a.mode = "primary";
				// Without a color of its own, the terminal UI gives the agent one of the theme's colors by its place in
				// the agent list (a pink one). A security review is shown in red. Only a hex value is accepted.
				a.color = AGENT_COLOR;
				a.system = frontPrompt(undefined, "scoping");
				a.permissions.push(...allow([...BUILTIN.front, ...securityActions("front")]));
			});
			editor.update(PLANNER_AGENT, (a: any) => {
				a.name = "Security planner";
				a.description = "One planning round of a security review run; started by opencode-security only.";
				a.mode = "all";
				a.hidden = true;
				a.system = plannerPrompt(undefined, config.maxWorkers);
				a.permissions.push(...allow([...BUILTIN.planner, ...securityActions("planner")]));
			});
			editor.update(REPORT_AGENT, (a: any) => {
				a.name = "Security report";
				a.description = "Writes texts of the consolidated security review report; started by opencode-security only.";
				a.mode = "all";
				a.hidden = true;
				a.system = "You write parts of a security review report. Output only what is asked for.";
				a.permissions.push({ action: "*", resource: "*", effect: "deny" });
			});
			editor.update(WORKER_AGENT, (a: any) => {
				a.name = "Security worker";
				a.description = "Executes one intent of a security review run; started by opencode-security only.";
				a.mode = "all";
				a.hidden = true;
				a.system = workerPrompt({});
				a.permissions.push(...allow([...BUILTIN.worker, ...WEB_TOOLS, ...securityActions("worker")]));
			});
		});

		// ── tools ─────────────────────────────────────────────────────
		const toolContexts = new Map<string, ToolContext>();
		await ctx.tool.transform((tools: any) => {
			tools.namespace({ name: NAMESPACE, description: "Review record and control tools of an opencode-security run" });
			for (const tool of SECURITY_TOOLS) {
				tools.add({
					name: tool.name,
					options: { codemode: false, namespace: NAMESPACE },
					description: tool.description,
					input: slim(zodToJsonSchema(z.object(tool.input), { $refStrategy: "none" })),
					execute: async (input: unknown, call: any) => {
						const d = maybeDb();
						const binding = d ? getBinding(d, call.sessionID) : undefined;
						if (!d || !binding) throw new Error(`opencode-security: this session is not part of a security review run. Start one with /${COMMAND} <request>.`);
						let base = toolContexts.get(call.sessionID);
						if (!base) {
							const intent = binding.intent_id ? engine.artifactDir(d.prepare("SELECT * FROM nodes WHERE id = ?").get(binding.intent_id) as never) : undefined;
							base = { db: d, role: binding.role === "worker" ? "worker" : "planner", cwd, dataDir: dataDir(cwd), ...(binding.intent_id ? { intentId: binding.intent_id } : {}), ...(intent ? { artifactDir: intent } : {}) };
							toolContexts.set(call.sessionID, base);
						}
						const context = Object.assign(base, { db: d, binding: getBinding(d, call.sessionID)!, engine, ask: (req: UserRequest) => ask(req, call), login: loginContext, browser: (args: unknown) => browserRequest(socketPath(cwd, call.sessionID), args, call.signal), refreshGhidra: () => refreshGhidra(config.ghidraServer, { force: true }), ...(binding.role === "worker" ? { ghidra: ghidraTools(d, binding, call.sessionID, base.artifactDir, call.signal) } : {}) }) as CallContext;
						const text = await callTool(tool, context, input);
						if (tool.name === "define_run") engine.onDefined();
						if (tool.name === "prove_goal" || tool.name === "abandon_goal") await engine.checkCompletion();
						return { content: text };
					},
				});
			}
		});

		// ── the command ───────────────────────────────────────────────
		const status = (): string => {
			const d = maybeDb();
			const run = d ? (getLiveRun(d) ?? latestEndedRun(d)) : undefined;
			if (!d || !run) return "There is no security review run in this directory yet.";
			return footerText(d, run.id, { phase: engine.roundRunning() ? "planner" : "idle", maxWorkers: config.maxWorkers, shortcut: "", continueHint: !getLiveRun(d) }).replace(/ ·  panel$/, "");
		};
		// ── deleting a run (docs/DESIGN.md §11) ───────────────────────
		/** What deleting a run removes and what stays, for the confirmation. */
		const deletionText = (d: Db, runId: number): string => {
			const p = deletionPreview(d, runId);
			if (!p) throw new ReviewError(`run #${runId} does not exist`);
			return [
				`Removes ${p.findings} finding(s), ${p.facts} fact(s), ${p.intents} intent(s), ${p.components} component(s) only this run used, its report and artifacts (${relative(cwd, runDirOf(cwd, runId))}/), and the sessions of its planner and workers.`,
				...(p.laterIntents ? [`${p.laterIntents} intent(s) of later runs started from this run's records; they lose that link, and their own facts and findings stay.`] : []),
				"This cannot be undone. Your conversation in this session is not changed.",
			].join("\n");
		};
		/** Delete an ended run: its records, its files, and the sessions opencode-security made for it. */
		const removeRun = async (runId: number): Promise<string> => {
			const d = database();
			const run = getRun(d, runId);
			if (!run) throw new ReviewError(`run #${runId} does not exist`);
			if (isLive(run)) throw new ReviewError(`run #${runId} is ${isPaused(run) ? "paused" : run.status}: stop it first ("/security-review stop" offers to delete it)`);
			const sessions = ownSessions(d, runId);
			const deleted = deleteRun(d, runId);
			const failed: string[] = [];
			try {
				rmSync(runDirOf(cwd, runId), { recursive: true, force: true });
			} catch (error) {
				failed.push(`${relative(cwd, runDirOf(cwd, runId))}/ (${(error as Error).message})`);
			}
			let lost = 0;
			for (const sessionID of sessions) {
				hosts.get(sessionID)?.kill();
				toolContexts.delete(sessionID);
				await ctx.session.remove({ sessionID }).catch((error: Error) => (lost++, log(`delete run #${runId}: session ${sessionID}: ${error.message}`)));
			}
			if (lost) failed.push(`${lost} of ${sessions.length} session(s)`);
			log(`run #${runId} deleted (${deleted.findings} findings, ${deleted.facts} facts, ${sessions.length - lost} sessions)`);
			const stale = deleted.status === "completed" && existsSync(join(cwd, CONSOLIDATED_REPORT_FILE));
			return `Run #${runId} deleted (${deleted.findings} finding(s), ${deleted.facts} fact(s)).${failed.length ? ` Could not remove: ${failed.join("; ")}.` : ""}${stale ? ` ${CONSOLIDATED_REPORT_FILE} still includes it; "/security-review report" rebuilds it.` : ""}`;
		};
		/** A question of opencode-security itself to the user; undefined when nobody could answer. */
		const askUser = async (runId: number, title: string, body: string, options: string[], web?: AskWeb): Promise<string | undefined> => {
			const d = database();
			const req = await ask(createRequest(d, { runId, kind: "decision", askedBy: "system", title, body, payload: { options, applied: 1, ...(web ? { web } : {}) } }), undefined);
			const choice = req.state === "answered" ? String(req.answer?.choice ?? "") : "";
			return options.includes(choice) ? choice : undefined;
		};
		const STOP_KEEP = "Stop and keep the run (partial report)";
		const STOP_DELETE = "Stop and delete the run";
		const STOP_CANCEL = "Cancel (keep running)";
		const DELETE_YES = "Delete";
		const DELETE_NO = "Keep";
		/** How the questions of stopping and deleting look in the web UI's question window. */
		const STOP_WEB = (runId: number): AskWeb => ({
			title: `Stop run ${runId}?`,
			lead: "Its workers are stopped at once. A kept run gets a partial report and can be continued later; a deleted run is removed with its records.",
			text: "",
			labels: ["Stop and keep", "Stop and delete", "Keep running"],
			danger: [1],
		});
		const deleteWeb = (d: Db, runId: number): AskWeb => ({ title: `Delete run ${runId}?`, lead: deletionText(d, runId).replace(/\n/g, " "), text: "", labels: ["Keep the run", "Delete"], danger: [1] });

		// ── web UI ────────────────────────────────────────────────────
		// Served by this process from the start of a run (docs/DESIGN.md §10), unless another process
		// already serves this directory. Failures never disturb a run.
		const ensureWeb = async (): Promise<{ server?: WebServer; port?: number; note?: string }> => {
			try {
				const r = await startWeb({ cwd, dbPath: dbPathOf(cwd) });
				if (r.kind === "started") log(`web UI: http://127.0.0.1:${r.server.port}`);
				if (r.kind === "started" || r.kind === "running") return { server: r.server };
				if (r.kind === "elsewhere") return { port: r.port, note: `another process (pid ${r.pid}) serves this directory's web UI` };
				const reason = r.kind === "failed" ? r.reason : "unknown";
				log(`web UI: ${reason}`);
				return { note: `the web UI could not start: ${reason}` };
			} catch (error) {
				log(`web UI: ${(error as Error).message}`);
				return { note: `the web UI could not start: ${(error as Error).message}` };
			}
		};
		const webLinkText = async (): Promise<{ text?: string; error?: string }> => {
			const web = await ensureWeb();
			const port = web.server?.port ?? web.port;
			if (!port) return { error: web.note ?? "the web UI is not running" };
			return { text: `${linksText(accessLinks(port))}\n${LINK_NOTE}` };
		};
		/** The web UI's addresses for the message that starts a run, or why there is none. */
		const webStartLines = async (): Promise<string> => {
			const link = await webLinkText();
			return link.text ? `Web UI: ${link.text.split("\n").slice(0, -1).join("\n")}` : `Web UI: not available (${link.error}).`;
		};

		/** What opencode would refuse in the planner's and the workers' model, read from its model list. */
		const modelProblems = async (sessionId: string): Promise<string[]> => {
			let catalog: CatalogModel[];
			try {
				const listed = await ctx.model.list();
				catalog = (Array.isArray(listed) ? listed : (listed?.data ?? [])) as CatalogModel[];
			} catch (error) {
				log(`model list: ${(error as Error).message}`);
				return [];
			}
			if (!catalog.length) return [];
			const front = await host.frontModel(sessionId);
			const problems: string[] = [];
			for (const kind of ["planner", "worker"] as const) {
				const model = roleModel(config, kind, front);
				if (!model) continue;
				const problem = modelProblem(kind, model, catalog, { model: !!(kind === "planner" ? config.plannerModel : config.workerModel), thinking: !!(kind === "planner" ? config.plannerThinking : config.workerThinking) });
				if (problem && !problems.includes(problem)) problems.push(problem);
			}
			// Auto mode's reviewer (docs/DESIGN.md §36), when the settings name its model or thinking level.
			if (config.autoModeModel || config.autoModeThinking) {
				const base = parseModel(config.autoModeModel) ?? front;
				const model = base && config.autoModeThinking ? { ...base, variant: config.autoModeThinking } : base;
				const problem = model ? modelProblem("autoMode", model, catalog, { model: !!config.autoModeModel, thinking: !!config.autoModeThinking }) : undefined;
				if (problem) problems.push(problem);
			}
			return problems;
		};

		/**
		 * /security-review <args> in a session. Returns the message that goes to the session's agent: the
		 * kickoff of a new run, or what to tell the user.
		 */
		const command = async (sessionId: string, args: string): Promise<string> => {
			const text = args.trim();
			const sayPlain = (message: string) => `[opencode-security] ${message}\nTell the user this in one or two sentences; do nothing else.`;
			if (!text) return sayPlain(USAGE);
			const loaded = loadConfigFor(cwd);
			config = loaded.config;
			// Problems of the settings files reach the user with whatever the command answers.
			const settingsNote = loaded.warnings.length ? `\n\n[opencode-security] Problems in the settings (opencode-security.json); tell the user each one:\n${loaded.warnings.map((w) => `- ${w.replace(/^opencode-security: /, "")}`).join("\n")}` : "";
			for (const w of loaded.warnings) log(w);
			const say = (message: string) => `${sayPlain(message)}${settingsNote}`;
			/** Refuse to start or continue work whose planner or worker model opencode would fail (docs/DESIGN.md §9). */
			const checkModels = async () => {
				const problems = await modelProblems(sessionId);
				if (problems.length) throw new ReviewError(`The settings name a model or thinking level that cannot be used, so nothing was started: ${problems.join("; ")}. Fix opencode-security.json and run the command again.`);
			};
			try {
				const d = database();
				if (text === "status") return say(status());
				if (text === "auto") return say(engine.autoStatus());
				if (text === "auto on" || text === "auto off") return say(engine.setAuto(text === "auto on"));
				if (text.startsWith("auto ")) throw new ReviewError('use "/security-review auto on", "/security-review auto off", or "/security-review auto" to see which it is');
				if (text === "pause") {
					const done = await engine.pause("user", "by the user");
					return say(done ? `Run #${done.runId} paused.${done.running ? ` ${done.running} worker(s) stopped; their sessions are kept.` : ""} "/security-review resume [message]" continues it.` : "There is no running security review to pause.");
				}
				if (text === "resume" || text.startsWith("resume ")) await checkModels();
				if (text === "resume" || text.startsWith("resume ") || text === "continue" || text.startsWith("continue ")) void ensureWeb();
				if (text === "resume" || text.startsWith("resume ")) return say(await engine.resume(sessionId, text.slice("resume".length).trim()));
				if (text === "stop" || text === "stop keep" || text === "stop delete") {
					const live = getLiveRun(d);
					if (!live) throw new ReviewError("there is no live run to stop");
					// A reopened run that was not confirmed yet goes back to how it ended: nothing to keep or delete.
					const reverting = live.status === "scoping" && !!live.scope_confirmed_at && !!pendingContinuation(d, live.id);
					let choice = reverting || text === "stop keep" ? STOP_KEEP : text === "stop delete" ? STOP_DELETE : await askUser(live.id, `Stop security review run #${live.id}?`, "The run can be kept with a partial report, or deleted with everything it recorded.", [STOP_KEEP, STOP_DELETE, STOP_CANCEL], STOP_WEB(live.id));
					// Nobody answered (no terminal attached): stopping is what was asked for, and nothing is deleted unasked.
					if (choice === undefined) choice = STOP_KEEP;
					if (choice === STOP_CANCEL) return say(`Run #${live.id} keeps running.`);
					if (choice === STOP_DELETE && (await askUser(live.id, `Delete run #${live.id}?`, deletionText(d, live.id), [DELETE_NO, DELETE_YES], deleteWeb(d, live.id))) !== DELETE_YES) return say(`Nothing was deleted, and run #${live.id} keeps running.`);
					const message = await engine.stop(choice === STOP_DELETE ? "stopped and deleted by user" : undefined);
					release(sessionId);
					if (choice !== STOP_DELETE || reverting) return say(message);
					return say(await removeRun(live.id));
				}
				const del = /^delete(?:\s+#?(\d+))?$/.exec(text);
				if (del) {
					const id = del[1] ? Number(del[1]) : undefined;
					if (!id) return say(`Say which run: /security-review delete <number>. Runs: ${listRuns(d, { limit: 20 }).map((r) => `#${r.id} (${r.status})`).join(", ") || "none"}.`);
					const run = getRun(d, id);
					if (!run) throw new ReviewError(`run #${id} does not exist`);
					if (isLive(run)) throw new ReviewError(`run #${id} is ${isPaused(run) ? "paused" : run.status}: stop it first ("/security-review stop" offers to delete it)`);
					const answer = await askUser(id, `Delete run #${id}?`, deletionText(d, id), [DELETE_NO, DELETE_YES], deleteWeb(d, id));
					if (answer !== DELETE_YES) return say(answer === DELETE_NO ? `Run #${id} was kept.` : `Run #${id} was not deleted: nobody confirmed it. Deleting needs your confirmation in the terminal.`);
					return say(await removeRun(id));
				}
				if (text === "report") return say(await writeReport(sessionId));
				if (text === "web") {
					const link = await webLinkText();
					return link.text ? `[opencode-security] Web UI of this directory's review records:\n${link.text}\nShow the user these lines exactly as written, and nothing else.` : say(`${link.error}.`);
				}
				if (text === "web stop") return say((await stopWeb(cwd, "stopped by the user")) ? "The web UI was stopped." : "This opencode process does not run the web UI of this directory.");
				if (text === "continue" || text.startsWith("continue ")) {
					await checkModels();
					await ctx.session.switchAgent({ sessionID: sessionId, agent: FRONT_AGENT }).catch(() => {});
					const { frontMessage } = await engine.continueRun(sessionId, text.slice("continue".length).trim());
					return frontMessage ? `${frontMessage}${settingsNote}` : say("The run continues.");
				}
				// A new run. Without the sandbox the user has to say so: in the settings, or with --no-sandbox.
				let request = text;
				let noSandbox = false;
				let autoFlag = false;
				for (let m = /^(--no-sandbox|--auto)(\s+|$)/.exec(request); m; m = /^(--no-sandbox|--auto)(\s+|$)/.exec(request)) {
					if (m[1] === "--auto") autoFlag = true;
					else noSandbox = true;
					request = request.slice(m[0].length);
				}
				if (!request) return say(USAGE);
				const live = getLiveRun(d);
				if (live) throw new ReviewError(isPaused(live) ? `run #${live.id} is paused. "/security-review resume" continues it, "/security-review stop" ends it.` : `run #${live.id} is still ${live.status}. Use "/security-review stop" first.`);
				await checkModels();
				let sandbox: { enforced: true } | { enforced: false; reason: string };
				if (!config.sandbox) sandbox = { enforced: false, reason: SANDBOX_SETTING_OFF };
				else if (noSandbox) sandbox = { enforced: false, reason: "the user started the run with --no-sandbox" };
				else {
					const failure = await probeSandbox();
					if (failure)
						return say(
							`The run was not started: the sandbox is unavailable (${failure}). On Linux it needs bubblewrap, socat and ripgrep, and Node 22.19 or newer. Without the sandbox the approved network rules reach commands only as instructions to the model; to accept that, start the review with "/security-review --no-sandbox <request>".`,
						);
					sandbox = { enforced: true };
				}
				await ctx.session.switchAgent({ sessionID: sessionId, agent: FRONT_AGENT }).catch(() => {});
				const up = resolveUpstream(process.env, config.upstreamProxy);
				const web = await webStartLines();
				const { kickoff } = await engine.startRun({ request, frontSessionId: sessionId, sandbox, web, ...(up.description ? { upstream: up.description } : {}), ...(autoFlag ? { auto: true } : {}) });
				return `${kickoff}${settingsNote}`;
			} catch (error) {
				if (error instanceof ReviewError) return say(error.message);
				log(`command failed: ${(error as Error).stack ?? error}`);
				return say(`The command failed: ${(error as Error).message}`);
			}
		};
		// One model call without tools, in a session of its own (the report's texts). opencode's stateless
		// generation is not used: it does not go through the session hooks provider plugins rely on.
		const oneShots = new Map<string, { system: string; resolve: () => void; reject: (error: Error) => void }>();
		const oneShot = async (system: string, user: string, model: ModelRef, title = "security review · report"): Promise<string> => {
			const session = await ctx.session.create({ agent: REPORT_AGENT, title, model });
			await ctx.session.update({ sessionID: session.id, archived: true }).catch(() => {});
			const done = new Promise<void>((resolve, reject) => oneShots.set(session.id, { system, resolve, reject }));
			const timer = setTimeout(() => oneShots.get(session.id)?.reject(new Error("the model did not answer within 5 min")), 300_000);
			try {
				await ctx.session.prompt({ sessionID: session.id, text: user });
				await done;
				const messages = (await ctx.session.context({ sessionID: session.id })) as any[];
				const last = [...messages].reverse().find((m) => m.type === "assistant");
				return ((last?.content ?? []) as Array<{ type: string; text?: string }>).filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n");
			} finally {
				clearTimeout(timer);
				oneShots.delete(session.id);
			}
		};

		/** /security-review report: the findings of all completed runs in ./security-review.md. */
		const writeReport = async (sessionId: string): Promise<string> => {
			const d = database();
			const input = collectReport(d);
			if (!input) return "No review run has completed in this directory, so there is nothing to report.";
			const target = join(cwd, CONSOLIDATED_REPORT_FILE);
			if (existsSync(target) && !(readFileSync(target, "utf8").split("\n", 1)[0] ?? "").startsWith(REPORT_MARKER))
				return `${CONSOLIDATED_REPORT_FILE} exists and was not written by opencode-security; move it away first.`;
			const configured = parseModel(config.reportModel);
			const model = configured ?? (await host.frontModel(sessionId));
			const complete: Complete | undefined = model ? (system, user) => oneShot(system, user, model) : undefined;
			const result = await consolidate(input, complete, {});
			const name = model ? `${model.providerID}/${model.id}` : undefined;
			writeFileSync(target, renderConsolidatedReport(input, result, { cwd, version: "0.1.0", ...(name ? { model: name } : {}) }));
			const fallbacks = result.entries.filter((e) => e.fallback).length;
			return `Wrote ${CONSOLIDATED_REPORT_FILE}: ${result.entries.length} entries from ${input.findings.length} finding(s) of ${input.runs.length} completed run(s)${name ? `, written with ${name}` : ", from the recorded text only"}${fallbacks ? `; the recorded text was used for ${fallbacks} of them` : ""}.`;
		};

		await ctx.command.transform((commands: any) => {
			commands.add({
				name: COMMAND,
				description: "authorized security review: <request> starts one [pause | resume | continue <message> | stop | delete <run> | auto on|off | status | report | web]; the control panel has its own key (ctrl+])",
				execute: async (invocation: any) => {
					const text = String(invocation.prompt?.text ?? "").trim();
					const message = await command(invocation.sessionID, text);
					await ctx.session.prompt({ sessionID: invocation.sessionID, text: message, metadata: { opencodeSecurity: "command" } });
				},
			});
		});

		// ── the terminal UI plugin ────────────────────────────────────
		/** The run in a few words, for the narrow place under the prompt. */
		const compactStatus = (d: Db, run: RunRow, waiting: number, webPort?: number): string => {
			const counts = intentCounts(d, run.id);
			const goals = listGoals(d, run.id);
			const sev = severityCounts(d, run.id);
			const findings = (["critical", "high", "medium", "low", "info"] as const).filter((k) => sev[k]).map((k) => `${sev[k]}${k[0]!.toUpperCase()}`).join(" ");
			const phase = waiting ? "needs your answer" : isPaused(run) ? "paused" : run.status === "scoping" ? "scoping" : run.status === "needs_attention" ? "needs attention" : engine.roundRunning() ? "planning" : counts.running ? "working" : "idle";
			return [`SR#${run.id} ${phase}`, webPort ? `web :${webPort}` : "", run.status === "scoping" ? "" : `workers ${counts.running}/${config.maxWorkers}${counts.queued ? `+${counts.queued}` : ""}`, goals.length ? `goals ${goals.length - countOpenGoals(d, run.id)}/${goals.length}` : "", findings ? `F ${findings}` : ""].filter(Boolean).join(" · ");
		};
		const webOf = (): RpcState["web"] => {
			const s = currentWebServer(cwd);
			return s ? { port: s.port } : null;
		};
		const rpcState = (input: any): RpcState => {
			const d = maybeDb();
			if (d && typeof input?.client === "string" && input.client) heartbeat(d, `tui:${input.client.slice(0, 60)}`, "tui", 0);
			const run = d ? (getLiveRun(d) ?? latestEndedRun(d)) : undefined;
			if (!d || !run) return { run: null, status: "", requests: [], policy: null, overview: "", web: webOf(), panelShortcut: config.panelShortcut };
			const live = isLive(run);
			const pv = getPolicy(d, run.id);
			const pending = requestsToShow(d, live ? run.id : undefined);
			return {
				run: { id: run.id, status: run.status, live, paused: isPaused(run), auto: !!run.auto_mode },
				status: live ? compactStatus(d, run, pending.length, webOf()?.port) : webOf() ? `web :${webOf()!.port}` : "",
				requests: pending.map((r) => ({ id: r.id, kind: r.kind, title: r.title, body: r.body, payload: r.payload })),
				policy: pv ? { version: pv.version, rules: pv.policy.rules.map((r) => ({ id: r.id, text: ruleLine({ ...r, disabled: false }), disabled: !!r.disabled })), advisories: pv.policy.advisories.map((a) => ({ text: a, off: pv.policy.advisories_off.includes(a) })) } : null,
				overview: input?.overview ? renderOverviewText(d, run.id) : "",
				web: webOf(),
				panelShortcut: config.panelShortcut,
			};
		};
		await ctx.rpc
			.register(SecurityRpc, {
				state: async (input: any) => rpcState(input),
				web: async () => webLinkText(),
				runs: async () => {
					const d = maybeDb();
					return { runs: d ? listRuns(d, { limit: 50 }).map((r) => ({ id: r.id, status: r.status, live: isLive(getRun(d, r.id)!), request: truncate(r.request ?? "", 80), findings: Object.values(r.findings).reduce((a, b) => a + b, 0) })) : [] };
				},
				deletion: async (input: any) => {
					try {
						return { text: deletionText(database(), Number(input?.id)) };
					} catch (error) {
						return { error: (error as Error).message };
					}
				},
				// The terminal UI asked the user itself before calling this.
				deleteRun: async (input: any) => {
					try {
						return { message: await removeRun(Number(input?.id)) };
					} catch (error) {
						return { error: (error as Error).message };
					}
				},
				answer: async (input: any) => {
					const d = database();
					const ok = answerRequest(d, Number(input?.id), input?.answer ?? {}, "tui");
					engine.applyAnswers();
					return { ok };
				},
				toggle: async (input: any) => engine.toggleConstraints({ rules: input?.rules ?? {}, advisories: input?.advisories ?? {} }),
			})
			.catch((error: Error) => log(`rpc: ${error.message}`));

		// ── hooks ─────────────────────────────────────────────────────
		const runOf = (d: Db, runId: number): RunRow | undefined => getRun(d, runId);
		await ctx.session.hook("prompt", async (event: any) => {
			const text = String(event.prompt?.text ?? "");
			// The user wrote to the front session of the live run: auto mode knows they are there (docs/DESIGN.md §36).
			try {
				const d = maybeDb();
				const live = d ? getLiveRun(d) : undefined;
				if (d && live && frontSession(d, live.id) === event.sessionID) engine.heardUser(text);
			} catch {
				// informational
			}
			// `opencode run "/security-review ..."` sends the command as a plain message.
			if (event.metadata?.opencodeSecurity !== "command" && new RegExp(`^/${COMMAND}(\\s|$)`).test(text)) event.prompt.text = await command(event.sessionID, text.slice(COMMAND.length + 1));
			release(event.sessionID);
		});

		await ctx.session.hook("context", async (event: any) => {
			const d = maybeDb();
			const binding = d ? getBinding(d, event.sessionID) : undefined;
			const names = Object.keys(event.tools ?? {});
			const shot = oneShots.get(event.sessionID);
			if (shot) {
				for (const n of names) delete event.tools[n];
				if (event.system?.[0]) event.system[0].text = shot.system;
				if (Array.isArray(event.system)) event.system.length = 1;
				return;
			}
			if (!d || !binding) {
				// Sessions outside a review never see the review's tools.
				for (const n of names) if (n.startsWith(TOOL_PREFIX)) delete event.tools[n];
				return;
			}
			const run = runOf(d, binding.run_id);
			const access = accessOf(d, binding);
			const own = new Set(toolsFor(access).map((t) => `${TOOL_PREFIX}${t.name}`));
			const builtin = new Set<string>(BUILTIN[binding.role]);
			if (binding.role === "worker" && config.workerWebTools !== false) for (const w of WEB_TOOLS) builtin.add(w);
			const browser = browserState();
			const browserOn = browser.available && browserAllowed(getPolicy(d, binding.run_id)?.policy);
			if (!browserOn) {
				own.delete(`${TOOL_PREFIX}browser`);
				own.delete(`${TOOL_PREFIX}request_user_login`);
			}
			// With Ghidra allowed, the worker's tool list waits for the probe, so a server started since the last one is seen.
			if (ghidraAllowed(getPolicy(d, binding.run_id)?.policy)) await probeGhidra();
			const ghidra = ghidraState();
			const ghidraOn = ghidra.available && ghidraAllowed(getPolicy(d, binding.run_id)?.policy);
			if (!ghidraOn) for (const n of GHIDRA_TOOL_NAMES) own.delete(`${TOOL_PREFIX}${n}`);
			for (const n of names) if (!(n.startsWith(TOOL_PREFIX) ? own.has(n) : builtin.has(n))) delete event.tools[n];
			const web = WEB_TOOLS.filter((w) => event.tools[w]);
			const language = run ? getRunLanguage(d, run.id)?.name : undefined;
			const named = config.outputLanguage !== "auto" ? config.outputLanguage : language;
			let system: string;
			if (binding.role === "planner") system = plannerPrompt(named, config.maxWorkers, browser, config.workerWebTools !== false, ghidra);
			else if (binding.role === "worker") system = workerPrompt({ web, browser: browserOn, ghidra: ghidraOn });
			else {
				const phase = frontPhase(d, run);
				system = frontPrompt(phase === "scoping" && config.outputLanguage === "auto" ? undefined : named, phase === "ended" ? "attending" : phase, browser, config.workerWebTools !== false, language, ghidra);
			}
			// The role's instructions replace the agent's; planner and worker sessions get no project instructions.
			const first = event.system?.[0];
			if (first) first.text = system;
			if (binding.role !== "front" && Array.isArray(event.system)) event.system.length = 1;
		});

		// A failed model request of the planner or a worker: a few retries, then the session fails and the run pauses.
		await ctx.session.hook("retry", (event: any) => {
			const d = maybeDb();
			const binding = d ? liveBinding(d, event.sessionID) : undefined;
			if (!binding || binding.role === "front") return;
			const decision = retryDecision(Number(event.attempt), event.error ?? {}, event.decision);
			event.decision = decision;
			log(`${binding.role} session ${event.sessionID}: model request failed (${event.error?.status ? `HTTP ${event.error.status}, ` : ""}${String(event.error?.type ?? "error")}); ${decision.retry ? `retry ${Number(event.attempt) - 1} of ${MODEL_RETRIES} in ${decision.delay} ms` : "no more retries"}`);
		});

		await ctx.session.hook("experimental.idle", async (event: any) => {
			oneShots.get(event.sessionID)?.resolve();
			const d = maybeDb();
			const binding = d ? getBinding(d, event.sessionID) : undefined;
			if (!d || !binding) return;
			if (binding.role !== "front") return void (releaseGhidra(event.sessionID), await engine.onSessionEnd(event.sessionID).catch((error) => log(`session end: ${(error as Error).stack ?? error}`)));
			// The front session: held open for the terminal wrapper while the run is live and not paused.
			const live = () => {
				const run = getLiveRun(d);
				// A paused run does nothing until it is resumed, so the wrapper's command ends with the pause.
				return !!run && !isPaused(run) && run.id === binding.run_id && frontSession(d, run.id) === event.sessionID;
			};
			if (!live() || !wrapperAttached(d)) return;
			await new Promise<void>((resolve) => {
				const timer = setInterval(() => {
					if (!live() || !wrapperAttached(d)) release(event.sessionID);
				}, 2000);
				holds.set(event.sessionID, () => {
					clearInterval(timer);
					resolve();
				});
			});
		});

		const recorders = new Map<string, ActivityRecorder>();
		const recorder = (d: Db, sessionId: string): ActivityRecorder | undefined => {
			const binding = getBinding(d, sessionId);
			if (!binding) return undefined;
			let r = recorders.get(sessionId);
			if (!r) {
				r = new ActivityRecorder({ db: () => records.peek(), runId: () => binding.run_id, actor: binding.role, ...(binding.intent_id ? { intentId: binding.intent_id } : {}), level: () => config.activityLog });
				recorders.set(sessionId, r);
			}
			return r;
		};
		const started = new Map<string, number>();
		await ctx.tool.hook("execute.before", async (event: any) => {
			const d = maybeDb();
			const binding = d ? getBinding(d, event.sessionID) : undefined;
			if (!d || !binding) return;
			const input = (event.input ?? {}) as Record<string, unknown>;
			// The review record is written by the security_ tools only.
			if (["write", "edit", "patch"].includes(event.tool)) {
				const path = typeof input.path === "string" ? input.path : undefined;
				const reason = path ? recordWriteRefusal(path, cwd, [...recordFiles(dbPathOf(cwd)), controlDir(cwd)]) : event.tool === "patch" ? "patch is not available during a security review" : undefined;
				if (reason) throw new Error(`opencode-security: ${reason}. Record results with the security_ tools.`);
			}
			// Web tools run outside the sandbox: they are for public information, never for the targets.
			if (event.tool === "webfetch") {
				const reason = await webToolRefusal("webfetch", { url: input.url }, { policy: getPolicy(d, binding.run_id)?.policy, scope: getScope(d, binding.run_id) });
				if (reason) throw new Error(reason);
			}
			// One long wait must not consume a worker's time.
			if (event.tool === "shell" && binding.role === "worker") {
				const cap = config.workerBashTimeoutSeconds * 1000;
				const requested = typeof input.timeout === "number" && input.timeout > 0 ? input.timeout : cap;
				event.input = { ...input, timeout: Math.min(requested, cap), background: false };
			}
			started.set(event.id, Date.now());
			recorder(d, event.sessionID)?.toolStart(event.id, activityName(event.tool), event.input);
		});
		await ctx.tool.hook("execute.after", (event: any) => {
			const d = maybeDb();
			if (!d || !getBinding(d, event.sessionID)) return;
			const failed = event.status === "error";
			const content = failed ? String(event.error?.message ?? "") : typeof event.result?.content === "string" ? event.result.content : ((event.result?.content ?? []) as Array<{ type?: string; text?: string }>).map((c) => c.text ?? "").join("\n");
			const t0 = started.get(event.id);
			started.delete(event.id);
			recorder(d, event.sessionID)?.toolEnd(event.id, activityName(event.tool), { content: [{ type: "text", text: content }] }, failed, t0 ? Date.now() - t0 : undefined);
		});

		await ctx.permission.hook("evaluate", async (event: any) => {
			const d = maybeDb();
			const binding = d ? getBinding(d, event.sessionID) : undefined;
			if (!d || !binding) return;
			// Redirects of webfetch are checked here, one by one.
			if (event.action === "webfetch") {
				for (const url of (event.resources ?? []) as string[]) {
					const reason = await webToolRefusal("webfetch", { url }, { policy: getPolicy(d, binding.run_id)?.policy, scope: getScope(d, binding.run_id) });
					if (reason) {
						event.effect = "deny";
						event.message = reason;
						return;
					}
				}
			}
			// Nobody answers permission requests of planner and worker sessions: what is not allowed is refused.
			if (binding.role !== "front" && event.effect === "ask") {
				event.effect = "deny";
				event.message = `opencode-security: ${event.action} needs a permission that review sessions do not have.`;
			}
		});

		await ctx.shell.hook("create.before", (event: any) => {
			const d = maybeDb();
			if (!d || !getLiveRun(d)) return;
			// The launcher decides when the command starts, by the session it belongs to: a bound session's
			// command runs in its sandbox host, any other in the shell opencode chose.
			if (!existsSync(launcherPath(cwd))) writeLauncher(cwd, node);
			event.env.OCSEC_REAL_SHELL = event.shell;
			event.shell = launcherPath(cwd);
		});

		// ── events ────────────────────────────────────────────────────
		const events = new AbortController();
		void (async () => {
			try {
				for await (const e of ctx.event.subscribe({ signal: events.signal })) {
					const sessionId = e?.data?.sessionID as string | undefined;
					if (!sessionId || typeof e.type !== "string") continue;
					if (e.type === "session.execution.failed" || e.type === "session.execution.interrupted") oneShots.get(sessionId)?.reject(new Error(String(e.data?.error?.message ?? e.type)));
					const db = records.open ? maybeDb() : undefined;
					if (!db) continue;
					try {
						if (e.type === "session.execution.failed") await engine.onSessionFailed(sessionId, `${e.data?.error?.status ? `HTTP ${e.data.error.status}: ` : ""}${String(e.data?.error?.message ?? e.data?.error?.type ?? "unknown error")}`);
						else if (e.type === "session.execution.interrupted") await engine.onSessionInterrupted(sessionId);
						else if (e.type === "session.execution.succeeded") (releaseGhidra(sessionId), await engine.onSessionEnd(sessionId));
						else if (e.type === "session.step.ended") {
							const t = e.data?.tokens ?? {};
							const binding = getBinding(db, sessionId);
							engine.recordUsage(sessionId, { input: t.input ?? 0, output: (t.output ?? 0) + (t.reasoning ?? 0), cacheRead: t.cache?.read ?? 0, cacheWrite: t.cache?.write ?? 0, cost: e.data?.cost ?? 0, turns: 1 }, binding?.model ?? undefined);
						} else if (e.type === "session.text.ended" && config.activityLog === "full") {
							const binding = liveBinding(db, sessionId);
							const text = String(e.data?.text ?? "").trim();
							if (binding && text) insertActivity(db, { run_id: binding.run_id, intent_id: binding.intent_id, actor: binding.role, kind: "say", summary: text.slice(0, 2000) });
						}
					} catch (error) {
						log(`event ${e.type}: ${(error as Error).stack ?? error}`);
					}
				}
			} catch (error) {
				if (!events.signal.aborted) log(`event stream ended: ${(error as Error).message}`);
			}
		})();

		// ── the terminal wrapper's mailbox ────────────────────────────
		const mailbox = setInterval(() => {
			const d = maybeDb();
			if (!d) return;
			let items: ReturnType<typeof takeInbox>;
			try {
				items = takeInbox(d);
			} catch {
				return;
			}
			for (const item of items) {
				const run = getLiveRun(d) ?? latestEndedRun(d);
				const front = run ? frontSession(d, run.id) : undefined;
				if (!front) continue;
				const text = item.kind === "command" ? `/${COMMAND} ${item.text}` : item.text;
				void ctx.session.prompt({ sessionID: front, text }).catch((error: Error) => log(`mailbox: ${error.message}`));
			}
		}, 500);
		mailbox.unref?.();

		// ── start and end ─────────────────────────────────────────────
		if (maybeDb()) {
			try {
				cancelSystemRequests(database(), "opencode was restarted before the user answered");
				const note = await engine.recover();
				if (note) log(note);
			} catch (error) {
				log(`recover: ${(error as Error).stack ?? error}`);
			}
		}
		return async () => {
			clearInterval(mailbox);
			events.abort();
			for (const sessionId of [...holds.keys()]) release(sessionId);
			await engine.shutdown().catch(() => {});
			for (const sessionId of [...hosts.keys()]) stopHost(sessionId);
			for (const r of recorders.values()) r.close();
			records.close();
		};
	},
});

/** Whether a run is live in a directory (used by tests). */
export function hasLiveRun(d: Db): boolean {
	return isLive(getLiveRun(d));
}
