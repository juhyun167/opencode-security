// The run engine (docs/DESIGN.md §4.5, §4.6): planner rounds, the worker pump, pause and resume, and the
// end of a run. It knows nothing about opencode itself:
// sessions are started, messaged, and stopped through EngineHost, and everything else is the record.
import { mkdirSync, writeFileSync, existsSync } from "node:fs";
import { join, relative } from "node:path";
import { roleModel, type SecurityConfig } from "../config.ts";
import { type Db, nowIso } from "../core/db.ts";
import {
	addNote,
	beginRound,
	bindSession,
	endBinding,
	endRound,
	frontSession,
	getBinding,
	intentSession,
	liveBinding,
	liveBindings,
	markApplied,
	answerRequest,
	autoKeptGoals,
	getRequest,
	openLeads,
	openRound,
	pendingRequests,
	renderNotes,
	reopenBinding,
	setRoundSession,
	unappliedRequests,
	clientAttached,
	type Binding,
	type UserRequest,
} from "../core/ext.ts";
import { detectLanguageName } from "../core/language.ts";
import { setRequestAutoAt } from "../core/asks.ts";
import { renderOverviewText, renderRunResult, renderWakeChanges, requestFile } from "../core/overview.ts";
import { dbPathOf, runDirOf } from "../core/paths.ts";
import { createHash } from "node:crypto";
import { blockCursor, getEnforcement, getPolicy, listBlocks, savePolicy, setEnforcement } from "../core/policy-store.ts";
import { type Policy, renderPolicy, ruleLine } from "../policy/policy.ts";
import { intentDirName, labelOf, nodeLabel } from "../core/refs.ts";
import { renderReport } from "../core/report.ts";
import { addUsage, setSelectedModels, type Usage } from "../core/runs.ts";
import {
	addEvent,
	cancelContinuation,
	claimNextQueued,
	continueHeldIntent,
	continueRun,
	countOpenGoals,
	createRun,
	finalizeIntent,
	getLiveRun,
	getNodeRow,
	getRun,
	getRunLanguage,
	getRunSettings,
	type RunSettings,
	setRunLanguage,
	setRunSettings,
	heldIntents,
	holdIntent,
	intentCounts,
	isLive,
	isPaused,
	type IntentState,
	latestEndedRun,
	listContinuations,
	listGoals,
	listIntents,
	markIntentResumed,
	maxEventId,
	MODEL_API_PAUSE,
	pauseReason,
	setRunAuto,
	type NodeRow,
	pendingContinuation,
	queueIntents,
	recordAttention,
	recordSteer,
	releaseHeld,
	requestCancel,
	requireResumable,
	ReviewError,
	type RunRow,
	type RunStatus,
	setHoldMode,
	setIntentSession,
	setReportPath,
	setRunPaused,
	setRunResumed,
	setRunStatus,
	strandedIntents,
	truncate,
} from "../core/store.ts";
import { attentionMessage, continueMessage, continueWorkerMessage, finalMessage, kickoffMessage, RESTART_NOTE, roundMessage, stallMessage, workerTask } from "../prompts.ts";
import { labelPack } from "../report/label-pack.ts";
import { applyPolicyAnswer } from "./approval.ts";
import { LOGIN_DECLINE, loginConsent, loginNotice, type LoginParams } from "./login.ts";
import { AUTO_RETRY_MINUTES, type AutoComplete, autoContext, autoJudge, type AutoOption, type AutoQuestion, autoRetryable, type AutoVerdict } from "./auto.ts";

export interface ModelRef {
	providerID: string;
	id: string;
	variant?: string;
}

/** What a sidecar needs to serve one actor's commands (src/sidecar/host.ts). */
export interface SidecarBinding {
	sessionId: string;
	runId: number;
	actor: "planner" | "worker";
	intentId?: number;
	db: string;
	cwd: string;
	artifactDir?: string;
	sandbox: "enforced" | "disabled";
}

/** How the engine reaches opencode. The plugin implements it; tests use a fake. */
export interface EngineHost {
	/** Create a session for a planner round or a worker. It must not run anything yet. */
	createSession(input: { role: "planner" | "worker"; title: string; model?: ModelRef }): Promise<string>;
	/** Send a message to a session; it starts the session or joins its running turn. */
	prompt(sessionId: string, text: string): Promise<void>;
	/** Stop a session's running turn. */
	interrupt(sessionId: string): Promise<void>;
	/** A message for the front session that starts a turn of its agent. */
	notifyFront(sessionId: string, text: string): Promise<void>;
	/** The model the front session uses; planner rounds and workers default to it. */
	frontModel(sessionId: string): Promise<ModelRef | undefined>;
	/** Start the sandbox host of a session. Returns a reason when it cannot start. */
	startSidecar(binding: SidecarBinding): Promise<string | undefined>;
	stopSidecar(sessionId: string): void;
	/** The front session's hold (docs/DESIGN.md §4.7) is released: the run ended or something needs the user. */
	releaseFront?(sessionId: string): void;
	/**
	 * Open the user's login window for a login request the user agreed to (docs/DESIGN.md §26.7), and
	 * resolve with what it ended with (src/engine/login.ts recordLogin).
	 */
	userLogin?(request: UserRequest): Promise<Record<string, unknown>>;
	/**
	 * Auto mode's reviewer (docs/DESIGN.md §36): one model call without tools. Absent where this process
	 * cannot make one; requests then wait for the user.
	 */
	complete?(system: string, user: string, runId: number): Promise<string>;
	/** Read opencode-security.json again, before a run is resumed (also by auto mode) or continued. */
	reloadConfig?(): void;
	/** Whether the sandbox can start on this machine; a reason when it cannot. */
	probeSandbox?(): Promise<string | undefined>;
	log?(message: string): void;
}

const MAX_STALL_INTERVENTIONS = 2;
/** Auto mode: how often the reviewer is asked about one request before it is left to the user. */
const AUTO_REVIEW_TRIES = 3;
/** Auto mode: how often the planner is started again when it leaves goals open with nothing in progress. */
const AUTO_STALL_TRIES = 2;
/** Auto mode: how often the reviewer keeps a goal before a further request to abandon it needs new facts. */
const AUTO_KEEP_TRIES = 2;
/** Auto mode: tries to go on count anew after this long without one. */
const AUTO_TRIES_FORGOTTEN_MS = 30 * 60_000;
const AUTO_OTHER = "Other (type an answer)";
/** A round that failed while pausing on model API errors is off is tried again after this long. */
export const FAILED_ROUND_RETRY_MS = 60_000;
/** Failed rounds in a row before the user is told (with pausing on model API errors off). */
export const MAX_FAILED_ROUNDS = 3;
/** Before a round is stopped, its tools' results tell the planner so for this long. */
export const ROUND_ENDING_MS = 60_000;
const REFUSAL_ATTENTION_THRESHOLD = 5;
export const SANDBOX_SETTING_OFF = 'turned off by the setting "sandbox": false in opencode-security.json';

/** What a worker is launched with: its model and thinking level (see WorkerSession.launch). */
function launchOf(model: ModelRef | undefined): string {
	return model ? `${model.providerID}/${model.id}${model.variant ? `#${model.variant}` : ""}` : "the default model";
}

function plural(n: number, one: string, many = `${one}s`): string {
	return `${n} ${n === 1 ? one : many}`;
}

type Taken = { ids: number[]; started: number[]; notices: string[] };

/** Pending changes for the next planner round. */
class Triggers {
	ids = new Set<number>();
	started: number[] = [];
	notices: string[] = [];
	force = false;
	get pending(): boolean {
		return this.ids.size > 0 || this.started.length > 0 || this.notices.length > 0 || this.force;
	}
	take(): Taken {
		const out = { ids: [...this.ids], started: [...new Set(this.started)], notices: this.notices };
		this.clear();
		return out;
	}
	/** Put back what a round was told and did not get to act on. */
	restore(taken: Taken): void {
		for (const id of taken.ids) this.ids.add(id);
		this.started.unshift(...taken.started);
		this.notices.unshift(...taken.notices);
		this.force = true;
	}
	clear(): void {
		this.ids = new Set();
		this.started = [];
		this.notices = [];
		this.force = false;
	}
}

export class Engine {
	readonly cwd: string;
	private readonly dbOf: () => Db;
	private readonly host: EngineHost;
	private readonly configOf: () => SecurityConfig;
	private triggers = new Triggers();
	private roundTimer: ReturnType<typeof setTimeout> | undefined;
	/** Starts a round when nothing changed for a while and workers run (plannerHeartbeatMinutes). */
	private heartbeat: ReturnType<typeof setTimeout> | undefined;
	/** The planner round in progress: its row id and session, and what it was told. */
	private round: { id: number; n: number; sessionId: string; startedAt: number; timeoutMs: number; taken: Taken; timeout?: ReturnType<typeof setTimeout>; cut?: boolean } | undefined;
	private starting = false;
	/** Rounds that failed in a row (with pausing on model API errors off). */
	private failedRounds = 0;
	private stallCount = 0;
	private stallNote: string | undefined;
	private finishing = false;
	private pausing = false;
	private resuming = false;
	private pumpChain: Promise<number[]> = Promise.resolve([]);
	private workerTimers = new Map<number, ReturnType<typeof setTimeout>>();
	private timedOut = new Set<number>();
	private refusalFlagged = new Set<number>();
	private lastBlockId = 0;
	private ticker: ReturnType<typeof setInterval> | undefined;
	private ticks = 0;
	private firstRound = false;
	// ── auto mode (docs/DESIGN.md §36) ──
	/** /security-review auto on|off while no run is live: what the next run of this process starts with. */
	autoNext: boolean | undefined;
	/** Tests: how long a request waits before auto mode answers it, instead of autoModeWaitSeconds; also the unit of its retry waits. */
	autoWaitMs: number | undefined;
	/** Since when auto mode answers for the live run (it counts a request's wait from then at the earliest). */
	private autoSince: number | undefined;
	/** Requests the reviewer is deciding now, failed reviews per request, and requests left to the user. */
	private autoDeciding = new Set<number>();
	private autoFailed = new Map<number, number>();
	private autoLeft = new Set<number>();
	private autoNotBefore = new Map<number, number>();
	/** A login went unanswered in auto mode: nobody is there until the user shows up again. */
	private userAway: string | undefined;
	/** What the user last said to the front session, for requests that come from carrying it out. */
	private lastUserText: string | undefined;
	private autoTimer: ReturnType<typeof setTimeout> | undefined;
	/** Automatic tries to go on (after a failure, or with nothing in progress), and when the last one was. */
	private autoTries = 0;
	private autoTriedAt = 0;

	private readonly failedRoundRetryMs: number;

	/** failedRoundRetryMs: how long a failed round waits before it is tried again (tests shorten it). */
	constructor(opts: { cwd: string; db: () => Db; host: EngineHost; config: () => SecurityConfig; failedRoundRetryMs?: number }) {
		this.failedRoundRetryMs = opts.failedRoundRetryMs ?? FAILED_ROUND_RETRY_MS;
		this.cwd = opts.cwd;
		this.dbOf = opts.db;
		this.host = opts.host;
		this.configOf = opts.config;
	}

	private get db(): Db {
		return this.dbOf();
	}
	private get config(): SecurityConfig {
		return this.configOf();
	}
	private log(message: string): void {
		this.host.log?.(message);
	}

	// ── paths ─────────────────────────────────────────────────────

	runDir(runId: number): string {
		return runDirOf(this.cwd, runId);
	}
	artifactDir(intent: NodeRow): string {
		return join(this.runDir(intent.run_id), "intents", intentDirName(this.db, intent));
	}

	liveRun(): RunRow | undefined {
		return getLiveRun(this.db);
	}

	/** The live run the engine works on: active or needing attention, and not paused. */
	private workingRun(): RunRow | undefined {
		const run = this.liveRun();
		return run && !isPaused(run) && !this.finishing ? run : undefined;
	}

	// ── start ─────────────────────────────────────────────────────

	/**
	 * Start a run for the user's request in the front session. `sandbox`: "enforced", or the reason the
	 * user accepted running without it. Returns the first message for the front agent.
	 */
	async startRun(input: { request: string; frontSessionId: string; sandbox: { enforced: true } | { enforced: false; reason: string }; upstream?: string; web?: string; auto?: boolean }): Promise<{ run: RunRow; kickoff: string }> {
		const db = this.db;
		const live = getLiveRun(db);
		if (live)
			throw new ReviewError(
				isPaused(live) ? `run #${live.id} is paused. Resume it or stop it first.` : `run #${live.id} is still ${live.status}. Stop it first, or resume it.`,
			);
		const fixed = this.config.outputLanguage !== "auto";
		const run = createRun(db, { request: input.request, sessionId: input.frontSessionId, language: { name: fixed ? this.config.outputLanguage : detectLanguageName(input.request), fixed }, auto: input.auto ?? this.autoNext ?? this.config.autoMode });
		this.autoReset();
		setRunSettings(db, run.id, this.runSettings());
		setEnforcement(db, run.id, {
			sandbox: input.sandbox.enforced ? "enforced" : "disabled",
			...(input.sandbox.enforced ? {} : { reason: input.sandbox.reason }),
			...(input.upstream ? { upstream: input.upstream } : {}),
		});
		mkdirSync(join(this.runDir(run.id), "intents"), { recursive: true });
		this.ensureRequestFile(run);
		bindSession(db, { sessionId: input.frontSessionId, runId: run.id, role: "front" });
		await this.enter(run);
		return { run, kickoff: kickoffMessage(input.request, run.id, this.cwd, input.web) };
	}

	/** Take up a live run: counters, the ticker, and the front session's sandbox. */
	async enter(run: RunRow): Promise<string | undefined> {
		this.finishing = false;
		this.stallCount = 0;
		this.stallNote = undefined;
		this.failedRounds = 0;
		this.stopTimers();
		this.triggers.clear();
		this.refusalFlagged.clear();
		this.lastBlockId = blockCursor(this.db, run.id).maxId;
		if (!this.ticker) {
			this.ticker = setInterval(() => void this.tick(), 1000);
			this.ticker.unref?.();
		}
		const front = frontSession(this.db, run.id);
		if (!front) return undefined;
		void this.syncModels(run);
		return this.host.startSidecar({
			sessionId: front,
			runId: run.id,
			actor: "planner",
			db: dbPathOf(this.cwd),
			cwd: this.cwd,
			sandbox: getEnforcement(this.db, run.id)?.sandbox === "disabled" ? "disabled" : "enforced",
		});
	}

	private ensureRequestFile(run: RunRow): void {
		try {
			const file = requestFile(this.runDir(run.id));
			if (existsSync(file)) return;
			mkdirSync(this.runDir(run.id), { recursive: true });
			writeFileSync(file, run.request);
		} catch {
			// without the file the request is given whole
		}
	}

	/** security_define_run recorded the scope: the planner's first round starts. */
	onDefined(): void {
		const run = this.liveRun();
		if (!run || run.status !== "active") return;
		this.firstRound = true;
		this.triggers.force = true;
		this.scheduleRound(0);
	}

	// ── planner rounds ────────────────────────────────────────────

	/** Remember a change for the next round. */
	trigger(change: { intentId?: number; started?: number[]; notice?: string; force?: boolean } = {}): void {
		if (change.intentId !== undefined) this.triggers.ids.add(change.intentId);
		if (change.started?.length) this.triggers.started.push(...change.started);
		if (change.notice) this.triggers.notices.push(change.notice);
		if (change.force) this.triggers.force = true;
		this.scheduleRound();
	}

	private scheduleRound(delay = this.config.wakeDebounceMs): void {
		if (this.roundTimer) clearTimeout(this.roundTimer);
		this.roundTimer = setTimeout(() => {
			this.roundTimer = undefined;
			void this.startRound().catch((error) => this.log(`round could not start: ${(error as Error).message}`));
		}, delay);
		this.roundTimer.unref?.();
	}

	/** No round starts by itself any more: the run pauses or ends, or another process took the records. */
	private stopTimers(): void {
		if (this.roundTimer) clearTimeout(this.roundTimer);
		if (this.heartbeat) clearTimeout(this.heartbeat);
		this.roundTimer = this.heartbeat = undefined;
	}

	/** While workers run and nothing changes, a round looks at them from time to time. */
	private armHeartbeat(): void {
		if (this.heartbeat) clearTimeout(this.heartbeat);
		this.heartbeat = undefined;
		const minutes = this.config.plannerHeartbeatMinutes;
		if (!minutes) return;
		this.heartbeat = setTimeout(() => {
			this.heartbeat = undefined;
			const run = this.workingRun();
			if (!run || (run.status !== "active" && run.status !== "needs_attention")) return;
			if (!this.round && !this.starting && intentCounts(this.db, run.id).running > 0) {
				this.triggers.force = true;
				this.scheduleRound(0);
			} else this.armHeartbeat();
		}, minutes * 60_000);
		this.heartbeat.unref?.();
	}

	private async plannerModel(run: RunRow, kind: "planner" | "worker"): Promise<ModelRef | undefined> {
		const configured = kind === "planner" ? this.config.plannerModel : this.config.workerModel;
		// The front session is asked only when the role has no model of its own.
		const front = configured ? undefined : frontSession(this.db, run.id);
		const model = roleModel(this.config, kind, front ? await this.host.frontModel(front) : undefined);
		this.recordModel(run.id, kind, model);
		return model;
	}

	/** Record the model a role's next reply comes from, so the web UI shows a change before that reply. */
	private recordModel(runId: number, kind: "planner" | "worker", model: ModelRef | undefined): void {
		if (!model) return;
		try {
			setSelectedModels(this.db, runId, { [kind]: `${model.providerID}/${model.id}` });
		} catch {
			// informational; never disturbs the run
		}
	}

	/** The models of both roles as they are now: read when the run is taken up (another front session, other settings). */
	private async syncModels(run: RunRow): Promise<void> {
		try {
			for (const kind of ["planner", "worker"] as const) await this.plannerModel(run, kind);
		} catch (error) {
			this.log(`models not recorded: ${(error as Error).message}`);
		}
	}

	/** What the round reads first: pending requests to the user, so the planner neither repeats nor waits for them. */
	private requestLines(runId: number): string {
		return pendingRequests(this.db, runId)
			.map((r) => `- request #${r.id} (${r.kind}, asked by the ${r.asked_by}) is waiting for the user: ${r.title}`)
			.join("\n");
	}

	private async startRound(): Promise<void> {
		const db = this.db;
		const run = this.workingRun();
		if (!run || (run.status !== "active" && run.status !== "needs_attention")) return;
		if (this.round || this.starting || this.resuming) return; // the round in progress is followed by another when it ends
		if (!this.triggers.pending && !this.stallNote) return;
		if (countOpenGoals(db, run.id) === 0 && listGoals(db, run.id).length > 0) return void this.checkCompletion();
		this.starting = true;
		try {
			const taken = this.triggers.take();
			const stall = this.stallNote;
			this.stallNote = undefined;
			const row = beginRound(db, run.id, { intents: taken.ids, started: taken.started, notices: taken.notices.length, stall: !!stall });
			const first = this.firstRound;
			this.firstRound = false;
			const continued = listContinuations(db, run.id).length > 0;
			const timeoutMs = this.config.plannerTimeoutMinutes * 60_000;
			const text = roundMessage({
				runId: run.id,
				round: row.round,
				time: new Date().toLocaleString(),
				minutes: this.config.plannerTimeoutMinutes,
				lead: first
					? continued
						? "The run is active again: what the user confirmed is recorded. Create intents for the new goals, dispatch them, and end the round."
						: "The run is active: the confirmed scope, goals, and policy are recorded. Create the first intents, dispatch them, and end the round."
					: "",
				changes: [...taken.notices.map((n) => `- ${n}`), renderWakeChanges(db, taken.ids, taken.started)].filter(Boolean).join("\n"),
				notes: renderNotes(db, run.id),
				requests: this.requestLines(run.id),
				leads: openLeads(db, run.id)
					.map((l) => `- ${nodeLabel(l.intent)} L${l.index}: ${truncate(l.title, 160)} · evidence: ${truncate(l.evidence.replace(/\s+/g, " "), 200)}`)
					.join("\n"),
				overview: renderOverviewText(db, run.id),
				undispatched: listIntents(db, run.id, ["open"]).map((i) => i.seq),
				...(stall ? { stall } : {}),
				...(this.autoOn(run) ? { autoWaitSeconds: Math.max(1, Math.round(this.autoWait() / 1000)) } : {}),
			});
			let sessionId: string;
			try {
				const model = await this.plannerModel(run, "planner");
				sessionId = await this.host.createSession({ role: "planner", title: `security review #${run.id} · planner round ${row.round}`, ...(model ? { model } : {}) });
				bindSession(db, { sessionId, runId: run.id, role: "planner", round: row.round, ...(model ? { model: `${model.providerID}/${model.id}` } : {}) });
				setRoundSession(db, row.id, sessionId);
				this.round = { id: row.id, n: row.round, sessionId, startedAt: Date.now(), timeoutMs, taken };
				this.round.timeout = setTimeout(() => void this.cutRound(row.id), timeoutMs);
				this.round.timeout.unref?.();
				if (this.heartbeat) clearTimeout(this.heartbeat);
				this.heartbeat = undefined;
				await this.host.prompt(sessionId, text);
			} catch (error) {
				endRound(db, row.id, "failed");
				if (this.round?.id === row.id) this.clearRound();
				// What the round was to be told is kept for the next one.
				this.triggers.restore(taken);
				if (stall) this.stallNote = stall;
				if (first) this.firstRound = true;
				await this.roundFailed(run.id, `the planner's round could not start: ${(error as Error).message}`);
			}
		} finally {
			this.starting = false;
		}
	}

	private clearRound(): void {
		if (this.round?.timeout) clearTimeout(this.round.timeout);
		const sessionId = this.round?.sessionId;
		this.round = undefined;
		if (sessionId) endBinding(this.db, sessionId);
	}

	/** A round that runs too long is stopped; the next one is told. */
	private async cutRound(rowId: number): Promise<void> {
		if (this.round?.id !== rowId) return;
		this.round.cut = true;
		await this.host.interrupt(this.round.sessionId).catch(() => {});
	}

	private async onRoundEnd(outcome: "ended" | "failed" | "interrupted", detail = ""): Promise<void> {
		const db = this.db;
		const round = this.round;
		if (!round) return;
		const cut = !!round.cut;
		endRound(db, round.id, outcome);
		this.clearRound();
		const run = this.liveRun();
		if (!run || this.finishing) return;
		if (outcome === "failed") {
			// What the round was told is told again: it did not get to act on it.
			this.triggers.restore(round.taken);
			return void (await this.roundFailed(run.id, `${MODEL_API_PAUSE} for the planner: ${truncate(detail || "unknown error", 300)}`));
		}
		this.failedRounds = 0;
		if (outcome === "interrupted") {
			// The run pauses (pause put back what the round was told); resume starts a new round.
			if (this.pausing || isPaused(run)) return;
			if (cut) this.triggers.notices.push(`The previous round was stopped after ${this.config.plannerTimeoutMinutes} min. What it did not record is lost; read the run state and continue.`);
			else {
				// Stopped from outside (the user interrupted the planner's session): the run pauses.
				this.triggers.restore(round.taken);
				this.stopTimers();
				setRunPaused(db, run.id, "user", "the planner's round was interrupted");
				await this.holdWorkers(run.id);
				return;
			}
		}
		await this.checkCompletion();
		const after = this.liveRun();
		if (!after || this.finishing || isPaused(after)) return;
		// Goals open and nothing in progress, asked, or about to be told: the round is run again with the
		// rule spelled out, and after two such rounds the user is told.
		const open = countOpenGoals(db, after.id);
		const counts = intentCounts(db, after.id);
		if (after.status === "active" && open > 0 && counts.running + counts.queued === 0 && !pendingRequests(db, after.id).length && !this.triggers.pending) {
			if (this.stallCount >= MAX_STALL_INTERVENTIONS) {
				this.stallCount = 0;
				if (this.autoGoOn(after.id, "stalled")) return;
				setRunStatus(db, after.id, "needs_attention", "system", "no work in progress while goals remain open");
				await this.tellFront(after.id, attentionMessage(after.id, open));
				return;
			}
			this.stallCount++;
			this.stallNote = stallMessage(after.id, open);
			return this.scheduleRound(0);
		}
		this.stallCount = 0;
		if (this.triggers.pending) this.scheduleRound(0);
		else this.armHeartbeat();
	}

	/**
	 * A round failed: the run pauses (the workers would meet the same), or, with pausing on model API
	 * errors off, the round is tried again later. After MAX_FAILED_ROUNDS failures in a row nothing is
	 * tried any more: the run waits for the user, as nobody else would notice that it stands still.
	 */
	private async roundFailed(runId: number, reason: string): Promise<void> {
		if (this.config.pauseOnProviderError) return void (await this.pauseForFailure(reason));
		this.failedRounds++;
		if (this.failedRounds >= MAX_FAILED_ROUNDS) {
			this.failedRounds = 0;
			if (this.autoGoOn(runId, "rounds_failed", reason)) return;
			const db = this.db;
			const run = getRun(db, runId);
			if (!run || !isLive(run)) return;
			if (run.status === "active") setRunStatus(db, runId, "needs_attention", "system", `${MAX_FAILED_ROUNDS} planner rounds failed in a row`);
			await this.tellFront(runId, attentionMessage(runId, countOpenGoals(db, runId), reason));
			return;
		}
		this.log(`a planner round of run #${runId} failed (${reason}); it is tried again in ${Math.round(this.failedRoundRetryMs / 1000)} s`);
		this.scheduleRound(this.failedRoundRetryMs);
	}

	private async tellFront(runId: number, text: string): Promise<void> {
		const front = frontSession(this.db, runId);
		if (!front) return;
		await this.host.notifyFront(front, text).catch((error) => this.log(`front session not told: ${(error as Error).message}`));
	}

	// ── session events (from the host) ────────────────────────────

	/** A bound session finished its turn. */
	async onSessionEnd(sessionId: string): Promise<void> {
		const b = liveBinding(this.db, sessionId);
		if (!b) return;
		if (b.role === "planner") {
			if (this.round?.sessionId === sessionId) await this.onRoundEnd("ended");
		} else if (b.role === "worker" && b.intent_id) await this.onWorkerEnd(b, { success: true });
	}

	async onSessionFailed(sessionId: string, message: string): Promise<void> {
		const b = liveBinding(this.db, sessionId);
		if (!b) return;
		if (b.role === "planner") {
			if (this.round?.sessionId === sessionId) await this.onRoundEnd("failed", message);
		} else if (b.role === "worker" && b.intent_id) await this.onWorkerEnd(b, { success: false, error: message });
	}

	async onSessionInterrupted(sessionId: string): Promise<void> {
		const b = liveBinding(this.db, sessionId);
		if (!b) return;
		if (b.role === "planner") {
			if (this.round?.sessionId === sessionId) await this.onRoundEnd("interrupted");
		} else if (b.role === "worker" && b.intent_id) await this.onWorkerEnd(b, { success: false, interrupted: true });
	}

	/** Tokens and cost of one model reply of a bound session. */
	recordUsage(sessionId: string, usage: Usage, model?: string): void {
		const b = getBinding(this.db, sessionId);
		if (!b) return;
		try {
			if (b.role === "worker" && b.intent_id) addUsage(this.db, b.run_id, `worker:${sessionId}`, b.intent_id, usage, model);
			else addUsage(this.db, b.run_id, b.role === "front" ? "front" : "planner", null, usage, model);
		} catch {
			// usage is informational
		}
	}

	// ── dispatch ──────────────────────────────────────────────────

	async dispatchIntents(ids: number[]): Promise<Record<string, unknown>> {
		const db = this.db;
		const run = this.liveRun();
		if (!run) throw new ReviewError("there is no live security review run");
		if (!Array.isArray(ids) || ids.length === 0) throw new ReviewError("intent_ids must list at least one intent");
		let result: ReturnType<typeof queueIntents>;
		try {
			result = queueIntents(db, run.id, ids);
		} catch (error) {
			if (error instanceof ReviewError) throw new ReviewError(`${error.message}. ${this.openIntentsNote(run.id)}`);
			throw error;
		}
		const started = await this.pump();
		return {
			started,
			queued_waiting: listIntents(db, run.id, ["queued"]).map((i) => i.id),
			newly_queued: result.queued,
			skipped: result.skipped,
			running: intentCounts(db, run.id).running,
			capacity: this.config.maxWorkers,
			next: "The workers run in the background. Finish what else this round needs and end it; a later round is told what they recorded.",
		};
	}

	openIntentsNote(runId: number): string {
		const open = listIntents(this.db, runId, ["open"]).map((i) => nodeLabel(i));
		return `Open intents: ${open.join(", ") || "none"}. Use the numbers security_add_intents returned, after it has returned.`;
	}

	pump(): Promise<number[]> {
		const next = this.pumpChain.then(() => this.pumpOnce()).catch((error) => {
			this.log(`pump failed: ${(error as Error).message}`);
			return [] as number[];
		});
		this.pumpChain = next;
		return next;
	}

	private async pumpOnce(): Promise<number[]> {
		const db = this.db;
		const run = this.workingRun();
		if (!run || this.resuming) return [];
		const started: number[] = [];
		while (intentCounts(db, run.id).running < this.config.maxWorkers) {
			const intent = claimNextQueued(db, run.id);
			if (!intent) break;
			if (await this.spawnWorker(run, intent)) started.push(intent.id);
		}
		return started;
	}

	private armWorkerTimeout(intentId: number, sessionId: string): void {
		const old = this.workerTimers.get(intentId);
		if (old) clearTimeout(old);
		const timer = setTimeout(() => {
			this.timedOut.add(intentId);
			void this.host.interrupt(sessionId).catch(() => {});
		}, this.config.workerTimeoutMinutes * 60_000);
		timer.unref?.();
		this.workerTimers.set(intentId, timer);
	}

	private async spawnWorker(run: RunRow, intent: NodeRow): Promise<boolean> {
		const db = this.db;
		const sandbox = getEnforcement(db, run.id)?.sandbox === "disabled" ? "disabled" : "enforced";
		const artifactDir = this.artifactDir(intent);
		mkdirSync(artifactDir, { recursive: true });
		const sidecar = (sessionId: string) =>
			this.host.startSidecar({ sessionId, runId: run.id, actor: "worker", intentId: intent.id, db: dbPathOf(this.cwd), cwd: this.cwd, artifactDir, sandbox });
		// An intent held by a pause continues in its worker's session when that session exists, and when the
		// worker was launched as one would be now: an opencode session keeps its model, so a worker launched
		// before opencode-security.json changed it is replaced by a new one, which reads what was recorded.
		const hold = intent.body.hold as { mode?: string; failure?: unknown } | undefined;
		const previous = hold ? intentSession(db, intent.id) : undefined;
		const model = await this.plannerModel(run, "worker");
		const launch = launchOf(model);
		const launchedWith = intent.body.subagent?.launch as string | undefined;
		if (hold?.mode === "session" && previous && launchedWith && launchedWith !== launch)
			this.log(`${nodeLabel(intent)} was launched with ${launchedWith} and the settings now name ${launch}: a new worker takes it over`);
		if (hold?.mode === "session" && previous && (!launchedWith || launchedWith === launch)) {
			try {
				reopenBinding(db, previous);
				const failure = await sidecar(previous);
				if (failure) this.log(`sandbox host of ${nodeLabel(intent)}: ${failure}`);
				continueHeldIntent(db, intent.id, { runId: previous, ...(launchedWith ? { launch: launchedWith } : {}) }, "session");
				this.armWorkerTimeout(intent.id, previous);
				await this.host.prompt(previous, continueWorkerMessage(nodeLabel(intent), !!hold.failure));
				return true;
			} catch (error) {
				this.log(`${nodeLabel(intent)} could not continue in its session (${(error as Error).message}); a new worker takes it over`);
				endBinding(db, previous);
				this.host.stopSidecar(previous);
				// the intent is still queued with its hold only if continueHeldIntent did not run; put it back to running either way below
			}
		}
		const goals = (db.prepare("SELECT n.seq, n.title FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'serves'").all(intent.id) as Array<{ seq: number; title: string }>)
			.map((g) => `goal #${g.seq} ${g.title}`)
			.join("; ");
		const task = workerTask({ runId: run.id, intentId: intent.seq, title: intent.title, objective: intent.body.objective, doneWhen: intent.body.done_when, method: intent.body.method, goals, language: getRunLanguage(db, run.id)?.name });
		let sessionId: string | undefined;
		try {
			sessionId = await this.host.createSession({ role: "worker", title: `security review #${run.id} · intent #${intent.seq} ${truncate(intent.title, 60)}`, ...(model ? { model } : {}) });
			bindSession(db, { sessionId, runId: run.id, role: "worker", intentId: intent.id, ...(model ? { model: `${model.providerID}/${model.id}` } : {}) });
			const failure = await sidecar(sessionId);
			if (failure) this.log(`sandbox host of ${nodeLabel(intent)}: ${failure}`);
			if (getNodeRow(db, intent.id)?.body.hold) continueHeldIntent(db, intent.id, { runId: sessionId, launch }, "restart");
			else setIntentSession(db, intent.id, { runId: sessionId, launch });
			this.armWorkerTimeout(intent.id, sessionId);
			await this.host.prompt(sessionId, hold ? `${task}\n\n${RESTART_NOTE}` : task);
			return true;
		} catch (error) {
			if (sessionId) {
				endBinding(db, sessionId);
				this.host.stopSidecar(sessionId);
			}
			finalizeIntent(db, intent.id, "failed", { completion: { success: false, summary: `worker could not be started: ${(error as Error).message}` }, hold: null }, "system", "spawn failed");
			this.trigger({ intentId: intent.id });
			return false;
		}
	}

	private releaseWorker(b: Binding): void {
		const timer = b.intent_id ? this.workerTimers.get(b.intent_id) : undefined;
		if (timer) clearTimeout(timer);
		if (b.intent_id) this.workerTimers.delete(b.intent_id);
		endBinding(this.db, b.session_id);
		this.host.stopSidecar(b.session_id);
	}

	private async onWorkerEnd(b: Binding, end: { success: boolean; error?: string; interrupted?: boolean }): Promise<void> {
		const db = this.db;
		const intentId = b.intent_id!;
		const node = getNodeRow(db, intentId);
		if (!node || node.state !== "running") return void this.releaseWorker(b);
		// A late event of a session another worker replaced.
		if (node.body.subagent?.runId && node.body.subagent.runId !== b.session_id) return void this.releaseWorker(b);
		const run = getRun(db, node.run_id);
		const timedOut = this.timedOut.delete(intentId);
		const reported = node.body.outcome?.outcome as IntentState | undefined;
		// The model API failed for this worker: its intent waits in its session, and the run pauses, as the
		// other workers would meet the same.
		if (!end.success && !end.interrupted && this.config.pauseOnProviderError && !node.body.cancel && !reported && !this.finishing) {
			holdIntent(db, intentId, "session", `${MODEL_API_PAUSE}: ${truncate(end.error ?? "unknown error", 200)}`, { cause: "model_error", last_error: end.error });
			this.releaseWorker(b);
			return void (await this.pauseForFailure(`${MODEL_API_PAUSE} for the worker of ${nodeLabel(node)}: ${truncate(end.error ?? "unknown error", 200)}`));
		}
		// Interrupted while the run pauses, or from outside: the intent waits for resume instead of failing.
		if (end.interrupted && !timedOut && !node.body.cancel && !reported && !this.finishing) {
			holdIntent(db, intentId, "session", this.pausing || isPaused(run) ? "with the run" : "its worker was interrupted");
			this.releaseWorker(b);
			return void this.pauseIfStranded();
		}
		let state: IntentState;
		if (node.body.cancel) state = "cancelled";
		else if (reported) state = reported;
		else if (timedOut) state = "failed";
		else state = end.success ? "done" : "failed";
		const completion = {
			success: end.success,
			state: timedOut ? "timeout" : end.interrupted ? "interrupted" : end.success ? "complete" : "failed",
			summary: truncate(
				String(node.body.outcome?.summary ?? (timedOut ? `the worker was stopped after ${this.config.workerTimeoutMinutes} min without completing the intent` : (end.error ?? ""))),
				2000,
			),
			...(end.error ? { error: truncate(end.error, 500) } : {}),
			session_id: b.session_id,
			...(!reported && state === "done" ? { note: "worker ended without security_complete_intent" } : {}),
			...(state === "failed"
				? {
						diagnosis: timedOut
							? { cause: "timeout", detail: `The worker ran for ${this.config.workerTimeoutMinutes} min (workerTimeoutMinutes) without calling security_complete_intent.` }
							: { cause: "model_error", detail: truncate(end.error ?? "the worker's session ended in an error", 300) },
					}
				: {}),
		};
		finalizeIntent(db, intentId, state, { completion, attention: null }, "system", completion.summary.slice(0, 120) || state);
		this.releaseWorker(b);
		this.trigger({ intentId });
		const started = await this.pump();
		if (started.length) this.trigger({ started });
	}

	async stopIntent(intentId: number, reason: string): Promise<Record<string, unknown>> {
		const db = this.db;
		const run = this.liveRun();
		if (!run) throw new ReviewError("there is no live security review run");
		const node = requestCancel(db, run.id, intentId, reason);
		if (node.state === "running") {
			const session = intentSession(db, intentId);
			if (session) await this.host.interrupt(session).catch(() => {});
			return { intent_id: intentId, state: "stopping", note: "The worker is being stopped; recorded results are kept." };
		}
		return { intent_id: intentId, state: node.state };
	}

	async steerIntent(intentId: number, message: string, from: "planner" | "user" = "planner"): Promise<Record<string, unknown>> {
		const db = this.db;
		const run = this.liveRun();
		if (!run) throw new ReviewError("there is no live security review run");
		const node = getNodeRow(db, intentId);
		if (!node || node.run_id !== run.id || node.kind !== "intent") throw new ReviewError(`the intent does not exist in run #${run.id}`);
		const name = nodeLabel(node);
		if (node.state !== "running") throw new ReviewError(`${name} is ${node.state}; only running intents can be steered${["failed", "exhausted"].includes(node.state) ? " (use security_resume_intent)" : ""}`);
		const session = intentSession(db, intentId);
		if (!session || !liveBinding(db, session)) throw new ReviewError(`${name} has no worker yet`);
		await this.host.prompt(session, `[opencode-security planner, ${name}] ${from === "user" ? "(from the user) " : ""}${message}`);
		recordSteer(db, intentId, message, "delivered");
		return { intent_id: intentId, delivery: "delivered", note: "The worker reads the message after its current tool call finishes; a running command is not interrupted." };
	}

	async resumeIntent(intentId: number, message: string): Promise<Record<string, unknown>> {
		const db = this.db;
		const run = this.liveRun();
		if (!run) throw new ReviewError("there is no live security review run");
		const { node, sessionId: previous } = requireResumable(db, run.id, intentId);
		const name = nodeLabel(node);
		if (intentCounts(db, run.id).running >= this.config.maxWorkers)
			throw new ReviewError(`all ${this.config.maxWorkers} worker slots are busy; resume it in a later round, or stop an intent first`);
		// A resumed session keeps its model: one launched before opencode-security.json changed it would go on without the change.
		const launchedWith = node.body.subagent?.launch as string | undefined;
		const launch = launchOf(await this.plannerModel(run, "worker"));
		if (launchedWith && launchedWith !== launch)
			throw new ReviewError(
				`${name}'s worker was launched with ${launchedWith}, and the settings now name ${launch} (opencode-security.json changed); a resumed session keeps its model. Create a new intent with parent_ids ["${name}"] instead; it can read this intent's artifact directory.`,
			);
		const text = `[opencode-security planner] Continue ${name} in this session. ${message}
First record anything you already learned with security_record_facts, then continue until done_when, and finish with security_complete_intent.`;
		try {
			reopenBinding(db, previous);
			if (!liveBinding(db, previous)) throw new Error("its session is not known");
			await this.host.startSidecar({
				sessionId: previous,
				runId: run.id,
				actor: "worker",
				intentId,
				db: dbPathOf(this.cwd),
				cwd: this.cwd,
				artifactDir: this.artifactDir(node),
				sandbox: getEnforcement(db, run.id)?.sandbox === "disabled" ? "disabled" : "enforced",
			});
			markIntentResumed(db, intentId, { runId: previous, ...(launchedWith ? { launch: launchedWith } : {}) }, message);
			this.armWorkerTimeout(intentId, previous);
			await this.host.prompt(previous, text);
		} catch (error) {
			throw new ReviewError(`the worker session could not be resumed (${(error as Error).message}). Create a new intent with parent_ids ["${name}"] instead; it can read this intent's artifact directory.`);
		}
		return { intent_id: intentId, state: "running", next: "The worker continues in the background; a later round is told what it recorded." };
	}

	// ── pause, resume, stop, continue ─────────────────────────────

	/** Interrupt every running worker; its intent is held for resume. */
	private async holdWorkers(runId: number): Promise<{ running: number }> {
		const db = this.db;
		const all = listIntents(db, runId, ["running"]);
		const running = all.filter((i) => !i.body.outcome?.outcome);
		for (const i of running) holdIntent(db, i.id, "session", "with the run");
		await Promise.all(
			all.map(async (i) => {
				const session = intentSession(db, i.id);
				if (!session) return void setHoldMode(db, i.id, "restart");
				await this.host.interrupt(session).catch(() => setHoldMode(db, i.id, "restart"));
			}),
		);
		for (const b of liveBindings(db, runId, "worker")) {
			const node = b.intent_id ? getNodeRow(db, b.intent_id) : undefined;
			// Held intents keep their session for resume; only the sandbox host stops.
			if (node?.body.hold) {
				const timer = this.workerTimers.get(node.id);
				if (timer) clearTimeout(timer);
				this.workerTimers.delete(node.id);
				endBinding(db, b.session_id);
				this.host.stopSidecar(b.session_id);
			}
		}
		return { running: running.length };
	}

	async pause(actor: "user" | "system", reason: string): Promise<{ runId: number; running: number } | undefined> {
		const db = this.db;
		const run = this.liveRun();
		if (!run || isPaused(run)) return undefined;
		this.pausing = true;
		try {
			this.stopTimers();
			// The record first: a worker that ends while it is being paused is then read as paused, not failed.
			setRunPaused(db, run.id, actor, reason);
			if (this.round) {
				// What the round in progress was told is told again after resume.
				this.triggers.restore(this.round.taken);
				this.round.taken = { ids: [], started: [], notices: [] };
				await this.host.interrupt(this.round.sessionId).catch(() => {});
				if (this.round) {
					endRound(db, this.round.id, "interrupted");
					this.clearRound();
				}
			}
			const { running } = await this.holdWorkers(run.id);
			return { runId: run.id, running };
		} finally {
			this.pausing = false;
		}
	}

	private async pauseForFailure(reason: string): Promise<void> {
		const run = this.liveRun();
		if (!run || isPaused(run) || this.finishing || this.pausing) return;
		const done = await this.pause("system", reason);
		if (!done) return;
		const later = this.autoResumeLater(reason);
		await this.tellFront(
			run.id,
			`[opencode-security] Run #${run.id} paused: ${reason}. ${done.running ? `${plural(done.running, "worker")} stopped; their sessions are kept. ` : ""}${later ? `${later} Tell the user;` : "Tell the user;"} "/security-review resume" continues the run when the cause is gone.`,
		);
		const front = frontSession(this.db, run.id);
		if (front) this.host.releaseFront?.(front);
	}

	private pauseIfStranded(): void {
		const db = this.db;
		const run = this.liveRun();
		if (!run || isPaused(run) || this.finishing || this.pausing) return;
		if (intentCounts(db, run.id).running > 0) return;
		if (!heldIntents(db, run.id).some((i) => !i.body.hold?.released)) return;
		this.stopTimers();
		setRunPaused(db, run.id, "user", "its workers were stopped");
	}

	/** Continue the live run: a paused one, or one left behind by a restart. Returns what to tell the user. */
	async resume(frontSessionId: string | undefined, message = "", by: "user" | "auto" = "user"): Promise<string> {
		const db = this.db;
		const live = this.liveRun();
		if (!live) throw new ReviewError('there is no paused or live run to resume. "/security-review continue <message>" reopens a run that has ended.');
		if (frontSessionId && frontSession(db, live.id) !== frontSessionId) bindSession(db, { sessionId: frontSessionId, runId: live.id, role: "front" });
		const wasPaused = isPaused(live);
		// What the user changed in opencode-security.json while the run was paused applies from now on.
		this.host.reloadConfig?.();
		const changes = await this.applySettings(live);
		let held: NodeRow[];
		this.resuming = true;
		try {
			if (wasPaused) setRunResumed(db, live.id, by === "auto" ? "system" : "user", by === "auto" ? "by auto mode, after a model API failure" : message ? "by the user, with a message" : "by the user");
			if (by === "user") this.autoStop();
			const pending = { ids: this.triggers.ids, started: this.triggers.started, notices: this.triggers.notices, force: this.triggers.force };
			await this.enter(getRun(db, live.id)!);
			Object.assign(this.triggers, pending);
			await this.reconcile();
			if (!wasPaused && intentCounts(db, live.id).running === 0) for (const i of strandedIntents(db, live.id)) holdIntent(db, i.id, "restart", "its worker was stopped");
			held = releaseHeld(db, live.id);
		} finally {
			this.resuming = false;
		}
		await this.pump();
		const run = getRun(db, live.id)!;
		let kept = "";
		if (run.status !== "scoping") {
			const lines = held.map((h) => {
				const n = getNodeRow(db, h.id)!;
				return `${nodeLabel(n)} "${n.title}" ${n.state === "running" ? "continues" : "waits for a free worker slot"}`;
			});
			// What the user says with resume is a direction for the planner, kept like every other one. A
			// message too long for a hint is still told to the next round, once.
			let direction = "";
			if (message) {
				try {
					const hint = addNote(db, live.id, "hint", "user", message);
					direction = ` The user gave a direction with it (hint #${hint}): ${truncate(message, 600)}`;
					kept = ` Your message is kept as a direction for the planner (hint #${hint}).`;
				} catch (error) {
					if (!(error instanceof ReviewError)) throw error;
					direction = ` The user's message: ${message}`;
					kept = ` Your message was told to the planner once but not kept as a direction: ${error.message}`;
				}
			}
			this.trigger({
				force: true,
				notice: `The run was ${wasPaused ? (by === "auto" ? "paused after a model API failure and auto mode resumed it" : "paused and the user resumed it") : "taken up again"}.${lines.length ? ` These intents were held, not failed; they continue as they were, do not re-plan them: ${lines.join("; ")}.` : ""}${
					changes.length ? ` opencode-security.json was changed meanwhile: ${changes.join("; ")}.` : ""
				}${direction}`,
			});
		}
		return `run #${live.id} resumed.${held.length ? ` ${plural(held.length, "intent")} continue${held.length === 1 ? "s" : ""}.` : ""}${changes.length ? ` Changed settings applied: ${changes.join("; ")}.` : ""}${kept}`;
	}

	/**
	 * After a restart of opencode: sessions the record calls running may be gone. Running intents are
	 * held, an open round is closed, and the run waits, paused, for the user (docs/DESIGN.md §4.8).
	 */
	async recover(): Promise<string | undefined> {
		const db = this.db;
		const live = this.liveRun();
		if (!live) return undefined;
		const round = openRound(db, live.id);
		if (round) endRound(db, round.id, "interrupted");
		for (const b of liveBindings(db, live.id)) if (b.role !== "front") endBinding(db, b.session_id);
		if (isPaused(live)) return `run #${live.id} is paused`;
		const running = listIntents(db, live.id, ["running"]);
		if (live.status === "scoping" && !running.length) {
			await this.enter(live);
			return undefined;
		}
		for (const i of running) holdIntent(db, i.id, "session", "opencode restarted");
		setRunPaused(db, live.id, "system", "opencode restarted while the run was in progress");
		this.triggers.force = true;
		return `run #${live.id} was in progress when opencode stopped; it is paused now`;
	}

	/** Workers the record calls running whose session is no longer bound: their intents are held. */
	private async reconcile(): Promise<void> {
		const db = this.db;
		const run = this.liveRun();
		if (!run) return;
		for (const intent of listIntents(db, run.id, ["running"])) {
			const session = intentSession(db, intent.id);
			if (session && liveBinding(db, session)) continue;
			holdIntent(db, intent.id, session ? "session" : "restart", "its worker was not running");
		}
	}

	/** Stop the live run and keep what was recorded (a partial report is written). */
	async stop(reason = "stopped by user"): Promise<string> {
		const db = this.db;
		const live = this.liveRun();
		if (!live) throw new ReviewError("there is no live run to stop");
		const pending = live.status === "scoping" && live.scope_confirmed_at ? pendingContinuation(db, live.id) : undefined;
		if (pending) {
			this.finishing = true;
			cancelContinuation(db, live.id);
			this.leave(live.id);
			return `run #${live.id} is ${pending.previous_status} again, as it was before it was continued. Its report is unchanged.`;
		}
		const report = await this.finishRun(live.id, "aborted", reason, false);
		return `run #${live.id} stopped. Report: ${report}`;
	}

	/** Reopen an ended run with the user's instruction. Returns the first message for the front agent, if any. */
	async continueRun(frontSessionId: string, message: string, runId?: number): Promise<{ run: RunRow; frontMessage?: string }> {
		const db = this.db;
		const live = this.liveRun();
		if (live) throw new ReviewError(`run #${live.id} is ${isPaused(live) ? "paused" : live.status}: continue reopens a run that has ended; use resume or stop for run #${live.id}.`);
		const target = runId !== undefined ? getRun(db, runId) : latestEndedRun(db);
		if (!target) throw new ReviewError("there is no run to continue. Start one with /security-review <request>.");
		if (target.status === "completed" && !message) throw new ReviewError(`run #${target.id} is completed: say what to do next, as in /security-review continue <message>.`);
		this.host.reloadConfig?.();
		const changes = await this.applySettings(target);
		const { status } = continueRun(db, target.id, { message, sessionId: frontSessionId });
		bindSession(db, { sessionId: frontSessionId, runId: target.id, role: "front" });
		const run = getRun(db, target.id)!;
		await this.enter(run);
		if (status === "active") {
			this.firstRound = true;
			this.trigger({
				notice: `The user continued this run after it was stopped. Intents the stop cancelled are not restarted: dispatch again what is still needed.${changes.length ? ` opencode-security.json was changed meanwhile: ${changes.join("; ")}.` : ""}`,
				force: true,
			});
		}
		return {
			run,
			frontMessage: continueMessage({ runId: run.id, previous: target.status, withMessage: !!message, scoped: !!target.scope_confirmed_at, overview: renderOverviewText(db, run.id), ...(message ? { message } : {}) }),
		};
	}

	// ── completion ────────────────────────────────────────────────

	async checkCompletion(): Promise<void> {
		const db = this.db;
		const run = this.liveRun();
		if (!run || this.finishing || run.status === "scoping") return;
		if (listGoals(db, run.id).length > 0 && countOpenGoals(db, run.id) === 0) await this.finishRun(run.id, "completed", "all goals resolved", true);
	}

	private leave(runId: number): void {
		this.stopTimers();
		this.autoStop();
		this.triggers.clear();
		for (const t of this.workerTimers.values()) clearTimeout(t);
		this.workerTimers.clear();
		for (const b of liveBindings(this.db, runId)) {
			this.host.stopSidecar(b.session_id);
			if (b.role !== "front") endBinding(this.db, b.session_id);
		}
		if (this.ticker) clearInterval(this.ticker);
		this.ticker = undefined;
		this.finishing = false;
	}

	/** End the run: stop workers, cancel pending intents, write the report, tell the front session. */
	private async finishRun(runId: number, status: RunStatus, reason: string, final: boolean): Promise<string> {
		const db = this.db;
		this.finishing = true;
		this.stopTimers();
		this.triggers.clear();
		const stops: string[] = [];
		for (const intent of listIntents(db, runId, ["running", "queued", "open"])) {
			const session = intentSession(db, intent.id);
			if (intent.state === "running" && session) stops.push(session);
			finalizeIntent(db, intent.id, "cancelled", { cancel: { reason: `run ${status}: ${reason}` }, hold: null }, "system", `run ${status}`);
		}
		const round = this.round;
		setRunStatus(db, runId, status, status === "aborted" ? "user" : "system", reason);
		// A round that just resolved the last goal is ending by itself; any other one is stopped.
		if (round && !final) stops.push(round.sessionId);
		if (round) {
			endRound(db, round.id, final ? "ended" : "interrupted");
			if (round.timeout) clearTimeout(round.timeout);
			this.round = undefined;
		}
		await Promise.allSettled(stops.map((s) => this.host.interrupt(s)));
		const reportFile = join(this.runDir(runId), "report.md");
		mkdirSync(this.runDir(runId), { recursive: true });
		writeFileSync(reportFile, renderReport(db, runId, { runDir: this.runDir(runId), version: "0.1.0", labels: labelPack(db, getRunLanguage(db, runId)?.name) }));
		const shown = relative(this.cwd, reportFile);
		setReportPath(db, runId, shown);
		const front = frontSession(db, runId);
		this.leave(runId);
		if (round) endBinding(db, round.sessionId);
		if (front) {
			if (final) await this.host.notifyFront(front, finalMessage(runId, status, shown, renderRunResult(db, runId))).catch(() => {});
			this.host.releaseFront?.(front);
		}
		return shown;
	}

	// ── settings changed while paused (docs/DESIGN.md §31) ────────

	/** The settings a run takes from opencode-security.json and keeps as its own (see RunSettings). */
	private runSettings(): RunSettings {
		return { autoMode: this.config.autoMode, sandbox: this.config.sandbox, outputLanguage: this.config.outputLanguage };
	}

	/**
	 * Apply to a run that is resumed or continued what opencode-security.json changed since the run last
	 * took it: sandbox, autoMode, outputLanguage. What the user switched for the run alone
	 * (/security-review auto on|off) stays while the file does not change. The other settings are read
	 * where they are used and apply by themselves (a paused worker launched with another model is
	 * replaced, see spawnWorker). Returns what changed, for the planner. Throws, leaving the run as it
	 * was, when the file turns the sandbox on and it cannot start.
	 */
	private async applySettings(run: RunRow): Promise<string[]> {
		const db = this.db;
		const config = this.config;
		const enforcement = getEnforcement(db, run.id);
		const language = getRunLanguage(db, run.id);
		// A run made before runs kept their settings: what its record shows.
		const taken = getRunSettings(db, run.id) ?? {
			autoMode: !!run.auto_mode,
			sandbox: !(enforcement?.sandbox === "disabled" && enforcement.reason === SANDBOX_SETTING_OFF),
			outputLanguage: language?.fixed ? language.name : "auto",
		};
		const changes: string[] = [];
		if (config.sandbox !== taken.sandbox) {
			const disabled = enforcement?.sandbox === "disabled";
			if (!config.sandbox && !disabled) {
				setEnforcement(db, run.id, { sandbox: "disabled", reason: SANDBOX_SETTING_OFF, ...(enforcement?.upstream ? { upstream: enforcement.upstream } : {}) });
				changes.push('the sandbox is now OFF ("sandbox": false): shell commands and the browser are not restricted by the approved rules, so keep to them yourself');
			} else if (config.sandbox && disabled) {
				const failure = this.host.probeSandbox ? await this.host.probeSandbox() : "this process cannot start it";
				if (failure) throw new ReviewError(`run #${run.id} was not resumed: opencode-security.json turns the sandbox on, but it cannot start (${failure}). Fix that, or set "sandbox": false again.`);
				setEnforcement(db, run.id, { sandbox: "enforced", ...(enforcement?.upstream ? { upstream: enforcement.upstream } : {}) });
				changes.push("the sandbox is now ON: shell commands and the browser are restricted by the approved rules");
			}
		}
		if (config.autoMode !== taken.autoMode && setRunAuto(db, run.id, config.autoMode)) {
			this.autoReset();
			if (!config.autoMode) this.autoStop();
			changes.push(config.autoMode ? "auto mode is now on: the user may be away" : "auto mode is now off: the user answers requests themselves");
		}
		if (config.outputLanguage !== taken.outputLanguage) {
			const next = config.outputLanguage === "auto" ? (language ? { name: language.name, fixed: false } : undefined) : { name: config.outputLanguage, fixed: true };
			if (next) {
				setRunLanguage(db, run.id, next);
				if (next.name !== language?.name) changes.push(`records and reports are written in ${next.name} from now on`);
			}
		}
		setRunSettings(db, run.id, this.runSettings());
		if (changes.length) addEvent(db, run.id, "settings_changed", "user", `opencode-security.json changed: ${changes.join("; ")}`);
		return changes;
	}

	// ── auto mode (docs/DESIGN.md §36) ────────────────────────────

	private autoWait(): number {
		return this.autoWaitMs ?? this.config.autoModeWaitSeconds * 1000;
	}

	/** Forget what auto mode knew about the user and its tries (a new run, or the user switched it). */
	private autoReset(): void {
		this.userAway = undefined;
		this.autoTries = 0;
		this.autoFailed.clear();
		this.autoLeft.clear();
		this.autoNotBefore.clear();
	}

	private autoStop(): void {
		if (this.autoTimer) clearTimeout(this.autoTimer);
		this.autoTimer = undefined;
	}

	/**
	 * Auto mode answers for the user: it is on for the live run, and the scope and the first rules are
	 * confirmed (a continued run that waits for what its instruction adds counts too).
	 */
	autoOn(run = this.liveRun()): boolean {
		if (!run || !isLive(run) || !run.auto_mode) return false;
		return run.status !== "scoping" || (!!run.scope_confirmed_at && !!pendingContinuation(this.db, run.id));
	}

	/** /security-review auto: which it is, for the live run or else for the next run. */
	autoStatus(): string {
		const live = this.liveRun();
		const on = live ? !!live.auto_mode : (this.autoNext ?? this.config.autoMode);
		const wait = Math.max(1, Math.round(this.autoWait() / 1000));
		return `auto mode is ${on ? "on" : "off"}${live ? ` for run #${live.id}` : " for the next run"}.${
			on ? ` After the scope and the first rules are confirmed, a request nobody answers within ${wait} s is answered by a reviewer that goes by what the user wrote.` : ""
		} "/security-review auto ${on ? "off" : "on"}" switches it.`;
	}

	/** /security-review auto on|off: switch auto mode for the live run, or else for the next run of this process. Returns what to tell the user. */
	setAuto(on: boolean): string {
		const db = this.db;
		const live = this.liveRun();
		this.autoReset();
		const wait = Math.max(1, Math.round(this.autoWait() / 1000));
		if (!live) {
			this.autoNext = on;
			return `auto mode is ${on ? "on" : "off"} for the next run started in this opencode process.`;
		}
		const changed = setRunAuto(db, live.id, on);
		if (!on) this.autoStop();
		if (changed && live.status !== "scoping")
			this.trigger({ notice: on ? "The user switched auto mode on: they may be away from now on." : "The user switched auto mode off: they answer requests themselves again. A login may be asked for again." });
		// Paused by a model API failure before it was switched on: auto mode goes on from there.
		const now = getRun(db, live.id)!;
		const pause = on && isPaused(now) ? pauseReason(db, live.id) : undefined;
		const later = pause?.failure ? this.autoResumeLater(pause.reason) : undefined;
		return `auto mode ${changed ? "is now" : "was already"} ${on ? "on" : "off"} for run #${live.id}.${
			on
				? ` Requests nobody answers within ${wait} s are answered by a reviewer that goes by what the user wrote; a login nobody answers counts as not possible.${live.status === "scoping" && !live.scope_confirmed_at ? " The scope and the first rules still wait for the user." : ""}`
				: " Open requests wait for the user again."
		}${later ? ` ${later}` : ""}`;
	}

	/** The user said something to the front session: they are there, and what they said is their latest instruction. */
	heardUser(text: string): void {
		const t = text.trim();
		if (!t || t.startsWith("[opencode-security")) return;
		if (!t.startsWith("/")) this.lastUserText = t;
		this.userBack();
	}

	private userBack(): void {
		this.autoTries = 0;
		if (!this.userAway) return;
		this.userAway = undefined;
		const run = this.liveRun();
		if (run?.auto_mode && run.status !== "scoping") this.trigger({ notice: "The user is back: a login by the user may be asked for again." });
	}

	/** Requests nobody answered in time are answered by auto mode (every tick). */
	private autoTick(): void {
		const db = this.db;
		const run = this.liveRun();
		if (!run || !this.autoOn(run)) {
			this.autoSince = undefined;
			// The web UI's question window no longer announces an automatic answer.
			db.prepare("UPDATE user_requests SET payload = json_remove(payload, '$.auto_at') WHERE state = 'pending' AND json_extract(payload, '$.auto_at') IS NOT NULL").run();
			return;
		}
		this.autoSince ??= Date.now();
		// The user answered something since a login went unanswered: they are back.
		if (this.userAway && db.prepare("SELECT 1 FROM user_requests WHERE state = 'answered' AND via IS NOT NULL AND via <> 'auto' AND answered_at > ? LIMIT 1").get(this.userAway)) this.userBack();
		const wait = this.autoWait();
		for (const req of pendingRequests(db, run.id)) {
			if (this.autoDeciding.has(req.id)) continue;
			if (this.autoLeft.has(req.id)) {
				setRequestAutoAt(db, req, undefined);
				continue;
			}
			const question = this.autoQuestion(run, req);
			if (!question) continue;
			const due = Math.max(Date.parse(req.created_at), this.autoSince, this.autoNotBefore.get(req.id) ?? 0) + (this.autoNotBefore.has(req.id) ? 0 : wait);
			// A login while the user is away is not asked for at all.
			const now = question === "login" && this.userAway;
			// The web UI's question window says when the request is answered without the user.
			if (!now) setRequestAutoAt(db, req, new Date(due).toISOString());
			if (!now && Date.now() < due) continue;
			this.autoDeciding.add(req.id);
			void this.autoDecide(run, req, question)
				.catch((error) => this.log(`auto mode: request #${req.id}: ${(error as Error).message}`))
				.finally(() => this.autoDeciding.delete(req.id));
		}
	}

	/** How auto mode answers a request: a login is not possible without the user; the others go to the reviewer. Undefined: never. */
	private autoQuestion(run: RunRow, req: UserRequest): "login" | { kind: AutoQuestion["kind"]; askedBy: "planner" | "front" } | undefined {
		if (req.asked_by !== "planner" && req.asked_by !== "front") return undefined;
		if (req.kind === "login") return "login";
		if (req.kind === "policy") return { kind: "rules", askedBy: req.asked_by };
		if (req.kind === "decision" && req.asked_by === "planner") return { kind: "question", askedBy: "planner" };
		// The front session's questions while a continued run waits for what its instruction adds.
		if (req.kind === "questions" && req.asked_by === "front") return { kind: run.status === "scoping" ? "scope" : "question", askedBy: "front" };
		return undefined;
	}

	private async autoDecide(run: RunRow, req: UserRequest, question: "login" | { kind: AutoQuestion["kind"]; askedBy: "planner" | "front" }): Promise<void> {
		const db = this.db;
		if (question === "login") {
			const name = (req.payload.params as LoginParams | undefined)?.name ?? "";
			const reason = this.userAway
				? "Nobody is there to log in: an earlier login request went unanswered, and the user has not shown up since."
				: `Nobody answered within ${Math.max(1, Math.round(this.autoWait() / 1000))} s (auto mode: the user is away). A login by the user is not possible for now.`;
			if (!answerRequest(db, req.id, { choice: LOGIN_DECLINE, reason }, "auto")) return;
			this.userAway ??= nowIso();
			addEvent(db, run.id, "auto_decision", "auto", `login "${name}" (request #${req.id}): not opened, the user is away`);
			return;
		}
		// Auto mode kept these goals twice already and nothing new was recorded since: the user decides.
		if (req.kind === "decision") {
			const stuck = autoKeptGoals(db, run.id, (req.payload.goal_ids ?? []) as number[]);
			if (stuck && stuck.times >= AUTO_KEEP_TRIES && !stuck.newFacts) {
				this.autoLeft.add(req.id);
				addEvent(db, run.id, "auto_decision", "auto", `request #${req.id} is left to the user: the goal was kept ${stuck.times} times and no fact was recorded since`);
				return;
			}
		}
		if (!this.host.complete) {
			this.autoLeft.add(req.id);
			this.log(`auto mode: request #${req.id} waits for the user: no model call is available for the reviewer`);
			return;
		}
		const complete: AutoComplete = (system, user) => this.host.complete!(system, user, run.id);
		const instruction = question.askedBy === "front" ? (run.status === "scoping" ? pendingContinuation(db, run.id)?.message || this.lastUserText : this.lastUserText) : undefined;
		const decided = await this.autoReview(complete, autoContext(db, run.id, instruction), req, question);
		if (!decided) {
			const n = (this.autoFailed.get(req.id) ?? 0) + 1;
			this.autoFailed.set(req.id, n);
			// No verdict: the request stays open, and the reviewer is tried again after another wait.
			this.autoNotBefore.set(req.id, Date.now() + this.autoWait());
			if (n >= AUTO_REVIEW_TRIES) {
				this.autoLeft.add(req.id);
				addEvent(db, run.id, "auto_decision", "auto", `request #${req.id} is left to the user: the reviewer gave no usable answer ${n} times`);
			}
			return;
		}
		// The user answered in the same moment: their answer stands.
		if (!answerRequest(db, req.id, decided.answer, "auto")) return;
		addEvent(db, run.id, "auto_decision", "auto", truncate(`request #${req.id} (${req.title}): ${decided.label}. ${decided.reason}`, 900));
		this.log(`auto mode answered request #${req.id}: ${decided.label}`);
	}

	/** The reviewer's verdicts as the answer the request takes. Undefined when one of them is missing. */
	private async autoReview(
		complete: AutoComplete,
		context: string,
		req: UserRequest,
		question: { kind: AutoQuestion["kind"]; askedBy: "planner" | "front" },
	): Promise<{ answer: Record<string, unknown>; label: string; reason: string } | undefined> {
		const judge = (body: string, options: AutoOption[], q?: string): Promise<AutoVerdict | undefined> => autoJudge(complete, context, { kind: question.kind, askedBy: question.askedBy, body, ...(q ? { question: q } : {}), options });
		const withNote = (v: AutoVerdict, typed: boolean) => (typed || !v.note ? v.reason : `${v.reason} ${v.note}`);
		if (req.kind === "policy") {
			const v = await judge(req.body, [{ label: "Approve" }, { label: "Reject", description: "nothing changes; say in note what crosses which words of the user", typed: "optional" }]);
			if (!v) return undefined;
			const approved = v.choice === 0;
			return { answer: { approved, ...(!approved && v.note ? { feedback: v.note } : {}), reason: withNote(v, !approved) }, label: approved ? "approved" : "rejected", reason: withNote(v, false) };
		}
		if (req.kind === "decision") {
			const labels = (req.payload.options ?? []) as string[];
			const descriptions = (req.payload.descriptions ?? []) as string[];
			const v = await judge(String(req.payload.question ?? req.body), [...labels.map((label, i) => ({ label, ...(descriptions[i] ? { description: descriptions[i] } : {}) })), { label: AUTO_OTHER, typed: "required" }]);
			if (!v) return undefined;
			const typed = v.choice === labels.length;
			const choice = typed ? v.note : labels[v.choice]!;
			return { answer: { choice, ...(typed ? { typed: true } : {}), reason: withNote(v, typed) }, label: truncate(choice, 200), reason: withNote(v, typed) };
		}
		if (req.kind === "questions") {
			const questions = (req.payload.questions ?? []) as Array<{ question: string; options: Array<{ label: string; description?: string }> }>;
			const answers: string[][] = [];
			const reasons: string[] = [];
			for (const q of questions) {
				const v = await judge(q.question, [...q.options.map((o) => ({ label: o.label, ...(o.description ? { description: o.description } : {}) })), { label: AUTO_OTHER, typed: "required" }]);
				if (!v) return undefined;
				const typed = v.choice === q.options.length;
				answers.push([typed ? v.note : q.options[v.choice]!.label]);
				reasons.push(withNote(v, typed));
			}
			return { answer: { answers, reason: reasons.join(" ") }, label: answers.map((a) => a.join(", ")).join(" / "), reason: reasons.join(" ") };
		}
		return undefined;
	}

	/** How long until auto mode's next try to go on, or undefined when it has given up. Tries count anew after a quiet half hour. */
	private autoDelay(reason: string): number | undefined {
		if (Date.now() - this.autoTriedAt > AUTO_TRIES_FORGOTTEN_MS) this.autoTries = 0;
		if (!autoRetryable(reason) || this.autoTries >= AUTO_RETRY_MINUTES.length) return undefined;
		return AUTO_RETRY_MINUTES[this.autoTries]! * (this.autoWaitMs ?? 60_000);
	}

	/**
	 * The run paused because the model API failed: in auto mode it is resumed after a wait that grows
	 * with every try. Returns what to tell the user, or undefined when auto mode is off.
	 */
	private autoResumeLater(reason: string): string | undefined {
		const run = this.liveRun();
		if (!run || !run.auto_mode || run.status === "scoping") return undefined;
		const delay = this.autoDelay(reason);
		if (delay === undefined) {
			const why = autoRetryable(reason) ? `${AUTO_RETRY_MINUTES.length} tries to go on failed` : "trying again does not cure this failure";
			addEvent(this.db, run.id, "auto_decision", "auto", `run stays paused: ${why}`);
			return `Auto mode does not resume it (${why}).`;
		}
		this.autoStop();
		const n = this.autoTries + 1;
		this.autoTimer = setTimeout(() => {
			this.autoTimer = undefined;
			const now = this.liveRun();
			if (!now || now.id !== run.id || !now.auto_mode || !isPaused(now) || !pauseReason(this.db, now.id)?.failure) return;
			this.autoTries++;
			this.autoTriedAt = Date.now();
			void this.resume(undefined, "", "auto").catch((error) => this.log(`auto mode could not resume run #${run.id}: ${(error as Error).message}`));
		}, delay);
		this.autoTimer.unref?.();
		return `Auto mode resumes it in ${Math.round(delay / 60_000) || "under 1"} min (try ${n} of ${AUTO_RETRY_MINUTES.length}).`;
	}

	/**
	 * The run would wait for the user (nothing in progress while goals are open, or its rounds failed). In
	 * auto mode the planner is started again instead, a bounded number of times. True when it was.
	 */
	private autoGoOn(runId: number, reason: "stalled" | "rounds_failed", detail = ""): boolean {
		const run = this.liveRun();
		if (!run || run.id !== runId || !this.autoOn(run)) return false;
		if (reason === "stalled") {
			if (Date.now() - this.autoTriedAt > AUTO_TRIES_FORGOTTEN_MS) this.autoTries = 0;
			if (this.autoTries >= AUTO_STALL_TRIES) return false;
			this.autoTries++;
			this.autoTriedAt = Date.now();
			addEvent(this.db, runId, "auto_decision", "auto", "goals are open and nothing is in progress: the planner was started again instead of waiting for the user");
			this.trigger({
				force: true,
				notice:
					"Auto mode: goals are open, nothing is in progress, and the user is away. Do not leave it so. Dispatch work toward the open goals from a side not tried yet (another entry point, another tool, the source instead of the running target or the reverse, a way around what blocks it). Only when the recorded facts show a goal is technically out of reach, ask with security_request_user_decision whether to abandon it; the reviewer answers in the user's place.",
			});
			return true;
		}
		const delay = this.autoDelay(detail);
		if (delay === undefined) return false;
		this.autoStop();
		this.autoTries++;
		this.autoTriedAt = Date.now();
		this.log(`auto mode: the planner of run #${runId} is started again in ${Math.round(delay / 1000)} s`);
		this.autoTimer = setTimeout(() => {
			this.autoTimer = undefined;
			if (this.autoOn()) this.trigger({ force: true });
		}, delay);
		this.autoTimer.unref?.();
		return true;
	}

	// ── periodic checks ───────────────────────────────────────────

	private async tick(): Promise<void> {
		this.ticks++;
		try {
			if (this.ticks % 2 === 0) this.checkRefusals();
			this.autoTick();
			this.applyAnswers();
			if (this.ticks % 5 === 0) await this.checkCompletion();
		} catch (error) {
			this.log(`tick: ${(error as Error).message}`);
		}
	}

	/** Answers to the planner's requests: an approved policy is saved, and the next round is told. */
	applyAnswers(): void {
		const db = this.db;
		const run = this.liveRun();
		if (!run) return;
		for (const req of unappliedRequests(db, run.id)) {
			if (req.asked_by !== "planner") continue; // the front's requests are applied by the tool that waits for them
			if (req.kind === "policy") {
				const r = applyPolicyAnswer(db, req.id);
				const auto = req.via === "auto";
				const who = auto ? "Auto mode's reviewer (the user did not answer)" : "The user";
				this.trigger({
					notice: r.approved
						? `${who} approved your policy request #${req.id}: policy v${r.version} is in force. Tell running workers with security_steer_intent if it matters to their work.`
						: `${who} rejected your policy request #${req.id}${r.feedback ? ` with this feedback: ${truncate(String(r.feedback), 600)}` : ""}${auto && r.reason && r.reason !== r.feedback ? ` Reason: ${truncate(String(r.reason), 400)}` : ""}. Nothing changed; ${auto ? "request the rules again without what the feedback names, and do not" : "do not"} propose the same rules again.`,
				});
			} else if (req.kind === "login") {
				markApplied(db, req.id);
				this.applyLogin(req);
			} else {
				markApplied(db, req.id);
				const a = req.answer ?? {};
				this.trigger({
					notice:
						req.state === "cancelled"
							? `Your request #${req.id} ("${truncate(req.title, 120)}") was cancelled without an answer.`
							: req.via === "auto"
								? `Auto mode's reviewer answered your request #${req.id} ("${truncate(req.title, 120)}") in the place of the user, who did not answer: ${truncate(String(a.choice ?? ""), 300)}. ${truncate(String(a.reason ?? ""), 1500)}`
								: `The user answered your request #${req.id} ("${truncate(req.title, 120)}"): ${truncate(String(a.choice ?? JSON.stringify(a)), 300)}${a.feedback ? ` (${truncate(String(a.feedback), 300)})` : ""}.`,
				});
			}
		}
	}

	/**
	 * Switch rules and advisories on or off. This is the user's own decision (made in the terminal UI), so
	 * it is stored as a new policy version without a request, and the planner is told.
	 */
	toggleConstraints(change: { rules?: Record<string, boolean>; advisories?: Record<string, boolean> }): { version?: number; error?: string } {
		const db = this.db;
		const run = this.liveRun();
		if (!run) return { error: "there is no live run" };
		const current = getPolicy(db, run.id);
		if (!current) return { error: "no policy has been approved yet" };
		const lines: string[] = [];
		const rules = current.policy.rules.map((r) => {
			const off = change.rules?.[r.id];
			if (off === undefined || off === !!r.disabled) return r;
			lines.push(`${off ? "switched off" : "switched on"}: ${ruleLine({ ...r, disabled: false })}`);
			const next = { ...r };
			if (off) next.disabled = true;
			else delete next.disabled;
			return next;
		});
		const offSet = new Set(current.policy.advisories_off);
		for (const a of current.policy.advisories) {
			const off = change.advisories?.[a];
			if (off === undefined || off === offSet.has(a)) continue;
			lines.push(`${off ? "switched off" : "switched on"}: advisory "${a}"`);
			if (off) offSet.add(a);
			else offSet.delete(a);
		}
		if (!lines.length) return {};
		const policy: Policy = { rules, advisories: current.policy.advisories, advisories_off: current.policy.advisories.filter((a) => offSet.has(a)) };
		const version = savePolicy(db, run.id, policy, `User change in the terminal UI: ${lines.join("; ")}`, { method: "panel", at: nowIso(), digest: createHash("sha256").update(renderPolicy(policy)).digest("hex") });
		addEvent(db, run.id, "policy_changed_by_user", "user", `policy v${version}: ${lines.join("; ")}`);
		if (run.status !== "scoping")
			this.trigger({ notice: `The user changed the rules of engagement (now policy v${version}): ${lines.join("; ")}. The change is already in force for every worker. Tell running workers with security_steer_intent if it matters to their work.` });
		return { version };
	}

	/** A request of the planner (or of opencode-security itself) was created: the front session is told, unless a terminal shows it. */
	async announceRequest(req: UserRequest): Promise<void> {
		if (clientAttached(this.db)) return;
		const how = req.kind === "policy" ? `security_request_policy_approval with request_id ${req.id}` : `security_present_request with request_id ${req.id}`;
		const who = req.asked_by === "system" ? "opencode-security" : "The planner";
		await this.tellFront(req.run_id, `[opencode-security] ${who} needs the user: request #${req.id} (${req.kind}): ${truncate(req.title, 160)}. Present it to the user now with ${how}.`);
	}

	/** The user answered the planner's login request: the window opens when they agreed, and a later round is told the result. */
	private applyLogin(req: UserRequest): void {
		const db = this.db;
		const params = (req.payload.params ?? {}) as LoginParams;
		const consent = loginConsent(req.answer?.choice);
		if (req.via === "auto") {
			this.trigger({ notice: loginNotice(req.id, params, { saved: false, away: true, note: String(req.answer?.reason ?? "") }) });
			return;
		}
		if (req.state !== "answered" || !consent.open) {
			if (req.state === "answered") addEvent(db, req.run_id, "user_login_declined", "user", `login "${params.name}" declined`);
			this.trigger({
				notice:
					req.state === "answered"
						? `The user declined your login request #${req.id} ("${params.name}")${String(req.answer?.choice ?? "").trim() && String(req.answer?.choice).trim() !== LOGIN_DECLINE ? ` and said: ${truncate(String(req.answer?.choice), 300)}` : ""}. Nothing was saved; do not ask for the same login again unless the user asks. Go on with work that needs no login of the user, or ask with security_request_user_decision how to go on.`
						: `Your login request #${req.id} ("${params.name}") was cancelled without an answer${req.answer?.reason ? ` (${truncate(String(req.answer.reason), 200)})` : ""}. Nothing was saved.`,
			});
			return;
		}
		if (!this.host.userLogin) {
			this.trigger({ notice: `Your login request #${req.id} ("${params.name}") could not be carried out: this opencode-security process cannot open a login window. Nothing was saved.` });
			return;
		}
		void this.host
			.userLogin(req)
			.then((result) => this.trigger({ notice: loginNotice(req.id, params, result) }))
			.catch((error) =>
				this.trigger({
					notice: `Your login request #${req.id} ("${params.name}") could not be carried out: ${truncate((error as Error).message, 300)}. Nothing was saved. Do not ask for the same login again until this is solved; ask the user with security_request_user_decision how to go on.`,
				}),
			);
	}

	/** Flag workers that keep hitting the policy, so the planner sees them. */
	private checkRefusals(): void {
		const db = this.db;
		const run = this.workingRun();
		if (!run) return;
		const fresh = listBlocks(db, run.id, { afterId: this.lastBlockId });
		if (fresh.length) this.lastBlockId = fresh[fresh.length - 1]!.id;
		for (const b of fresh) if (b.action === "sandbox" && b.intent_id) this.trigger({ intentId: b.intent_id });
		const heavy = db
			.prepare("SELECT intent_id, SUM(count) c FROM policy_blocks WHERE run_id = ? AND intent_id > 0 AND action <> 'sandbox' GROUP BY intent_id HAVING c >= ?")
			.all(run.id, REFUSAL_ATTENTION_THRESHOLD) as Array<{ intent_id: number; c: number }>;
		for (const h of heavy) {
			if (this.refusalFlagged.has(h.intent_id)) continue;
			this.refusalFlagged.add(h.intent_id);
			const node = getNodeRow(db, h.intent_id);
			if (!node || node.state !== "running") continue;
			const targets = listBlocks(db, run.id, { intentId: h.intent_id })
				.slice(-3)
				.map((b) => `${b.action} ${b.target}`)
				.join(", ");
			if (recordAttention(db, h.intent_id, { reason: "policy_refusals", message: `the policy refused ${h.c} accesses by this worker (${targets}); it may be working outside the approved scope`, at: nowIso() }))
				this.trigger({ intentId: h.intent_id });
		}
	}

	/** The plugin is unloading: nothing may keep running without it (docs/DESIGN.md §4.8). */
	async shutdown(): Promise<void> {
		const run = this.liveRun();
		if (run && !isPaused(run) && run.status !== "scoping") await this.pause("system", "the opencode-security plugin was unloaded").catch(() => {});
		if (run) this.leave(run.id);
		if (this.ticker) clearInterval(this.ticker);
		this.ticker = undefined;
	}

	/**
	 * The review records were removed (the user deleted .opencode-security/, or another database took
	 * its place): every run the engine worked on is gone with them. Forget it without touching the
	 * database, which no longer holds it; the caller stops the sessions and sandbox hosts.
	 */
	recordsRemoved(): void {
		this.stopTimers();
		this.autoStop();
		this.autoReset();
		this.failedRounds = 0;
		if (this.round?.timeout) clearTimeout(this.round.timeout);
		this.round = undefined;
		this.triggers.clear();
		for (const t of this.workerTimers.values()) clearTimeout(t);
		this.workerTimers.clear();
		if (this.ticker) clearInterval(this.ticker);
		this.ticker = undefined;
		this.timedOut.clear();
		this.refusalFlagged.clear();
		this.lastBlockId = 0;
		this.stallCount = 0;
		this.stallNote = undefined;
		this.starting = false;
		this.finishing = false;
		this.pausing = false;
		this.resuming = false;
		this.firstRound = false;
		this.pumpChain = Promise.resolve([]);
	}

	/** For the status line: whether a planner round is in progress. */
	roundRunning(): boolean {
		return !!this.round;
	}

	/** The round of this session is stopped in under a minute: its tools' results say so. */
	roundEndingSoon(sessionId: string): boolean {
		const r = this.round;
		return !!r && r.sessionId === sessionId && Date.now() >= r.startedAt + r.timeoutMs - Math.min(ROUND_ENDING_MS, r.timeoutMs / 2);
	}

	/** Labels for tool results. */
	label(id: number): string {
		return labelOf(this.db, id);
	}

	eventCursor(runId: number): number {
		return maxEventId(this.db, runId);
	}

	note(runId: number, summary: string): void {
		addEvent(this.db, runId, "note", "system", summary);
	}
}
