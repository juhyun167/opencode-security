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
	log?(message: string): void;
}

const MAX_STALL_INTERVENTIONS = 2;
/** A round that failed while pausing on model API errors is off is tried again after this long. */
export const FAILED_ROUND_RETRY_MS = 60_000;
/** Failed rounds in a row before the user is told (with pausing on model API errors off). */
export const MAX_FAILED_ROUNDS = 3;
/** Before a round is stopped, its tools' results tell the planner so for this long. */
export const ROUND_ENDING_MS = 60_000;
const REFUSAL_ATTENTION_THRESHOLD = 5;
export const SANDBOX_SETTING_OFF = 'turned off by the setting "sandbox": false in opencode-security.json';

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
	async startRun(input: { request: string; frontSessionId: string; sandbox: { enforced: true } | { enforced: false; reason: string }; upstream?: string; web?: string }): Promise<{ run: RunRow; kickoff: string }> {
		const db = this.db;
		const live = getLiveRun(db);
		if (live)
			throw new ReviewError(
				isPaused(live) ? `run #${live.id} is paused. Resume it or stop it first.` : `run #${live.id} is still ${live.status}. Stop it first, or resume it.`,
			);
		const fixed = this.config.outputLanguage !== "auto";
		const run = createRun(db, { request: input.request, sessionId: input.frontSessionId, language: { name: fixed ? this.config.outputLanguage : detectLanguageName(input.request), fixed } });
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
		// An intent held by a pause continues in its worker's session when that session exists.
		const hold = intent.body.hold as { mode?: string; failure?: unknown } | undefined;
		const previous = hold ? intentSession(db, intent.id) : undefined;
		if (hold?.mode === "session" && previous) {
			try {
				reopenBinding(db, previous);
				const failure = await sidecar(previous);
				if (failure) this.log(`sandbox host of ${nodeLabel(intent)}: ${failure}`);
				continueHeldIntent(db, intent.id, { runId: previous }, "session");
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
			const model = await this.plannerModel(run, "worker");
			sessionId = await this.host.createSession({ role: "worker", title: `security review #${run.id} · intent #${intent.seq} ${truncate(intent.title, 60)}`, ...(model ? { model } : {}) });
			bindSession(db, { sessionId, runId: run.id, role: "worker", intentId: intent.id, ...(model ? { model: `${model.providerID}/${model.id}` } : {}) });
			const failure = await sidecar(sessionId);
			if (failure) this.log(`sandbox host of ${nodeLabel(intent)}: ${failure}`);
			if (getNodeRow(db, intent.id)?.body.hold) continueHeldIntent(db, intent.id, { runId: sessionId }, "restart");
			else setIntentSession(db, intent.id, { runId: sessionId });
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
			markIntentResumed(db, intentId, { runId: previous }, message);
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
		await this.tellFront(run.id, `[opencode-security] Run #${run.id} paused: ${reason}. ${done.running ? `${plural(done.running, "worker")} stopped; their sessions are kept. ` : ""}Tell the user; "/security-review resume" continues the run when the cause is gone.`);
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
	async resume(frontSessionId: string | undefined, message = ""): Promise<string> {
		const db = this.db;
		const live = this.liveRun();
		if (!live) throw new ReviewError('there is no paused or live run to resume. "/security-review continue <message>" reopens a run that has ended.');
		if (frontSessionId && frontSession(db, live.id) !== frontSessionId) bindSession(db, { sessionId: frontSessionId, runId: live.id, role: "front" });
		const wasPaused = isPaused(live);
		let held: NodeRow[];
		this.resuming = true;
		try {
			if (wasPaused) setRunResumed(db, live.id, "user", message ? "by the user, with a message" : "by the user");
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
				notice: `The run was ${wasPaused ? "paused and the user resumed it" : "taken up again"}.${lines.length ? ` These intents were held, not failed; they continue as they were, do not re-plan them: ${lines.join("; ")}.` : ""}${direction}`,
			});
		}
		return `run #${live.id} resumed.${held.length ? ` ${plural(held.length, "intent")} continue${held.length === 1 ? "s" : ""}.` : ""}${kept}`;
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
		const { status } = continueRun(db, target.id, { message, sessionId: frontSessionId });
		bindSession(db, { sessionId: frontSessionId, runId: target.id, role: "front" });
		const run = getRun(db, target.id)!;
		await this.enter(run);
		if (status === "active") {
			this.firstRound = true;
			this.trigger({ notice: "The user continued this run after it was stopped. Intents the stop cancelled are not restarted: dispatch again what is still needed.", force: true });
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

	// ── periodic checks ───────────────────────────────────────────

	private async tick(): Promise<void> {
		this.ticks++;
		try {
			if (this.ticks % 2 === 0) this.checkRefusals();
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
				this.trigger({
					notice: r.approved
						? `The user approved your policy request #${req.id}: policy v${r.version} is in force. Tell running workers with security_steer_intent if it matters to their work.`
						: `The user rejected your policy request #${req.id}${r.feedback ? ` with this feedback: ${r.feedback}` : ""}. Nothing changed; do not propose the same rules again.`,
				});
			} else {
				markApplied(db, req.id);
				const a = req.answer ?? {};
				this.trigger({
					notice:
						req.state === "cancelled"
							? `Your request #${req.id} ("${truncate(req.title, 120)}") was cancelled without an answer.`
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

	/** A request of the planner was created: the front session is told, unless a terminal wrapper shows it. */
	async announceRequest(req: UserRequest): Promise<void> {
		if (clientAttached(this.db)) return;
		const how = req.kind === "policy" ? `security_request_policy_approval with request_id ${req.id}` : `security_present_request with request_id ${req.id}`;
		await this.tellFront(req.run_id, `[opencode-security] The planner needs the user: request #${req.id} (${req.kind}): ${truncate(req.title, 160)}. Present it to the user now with ${how}.`);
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
