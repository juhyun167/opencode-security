// opencode-security settings: ~/.config/opencode/opencode-security.json, then <project>/.opencode/opencode-security.json,
// then the file named by OPENCODE_SECURITY_CONFIG. Later files win.
import { ACTIVITY_LEVELS, type ActivityLevel } from "./core/activity.ts";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { languageName } from "./core/language.ts";

export interface SecurityConfig {
	/** Concurrent workers, 1-8. */
	maxWorkers: number;
	workerTimeoutMinutes: number;
	/** Model of the workers, as "provider/model" or "provider/model#variant". Omit to use the front session's model. */
	workerModel?: string;
	/**
	 * Thinking level of the workers: the id of a variant of their model, e.g. "high". It wins over a
	 * #variant in workerModel. Omit to keep the model's own: the front session's variant when
	 * workerModel is omitted, else the one named in workerModel, else the model's default.
	 */
	workerThinking?: string;
	/** Thinking level of the planner's rounds; as workerThinking, for plannerModel. */
	plannerThinking?: string;
	/** Model of the planner's rounds, as "provider/model" or "provider/model#variant". Omit to use the front session's model. */
	plannerModel?: string;
	/** false: workers get no websearch and webfetch tools. */
	workerWebTools: boolean;
	/** Upper bound for one planner round, in minutes. */
	plannerTimeoutMinutes: number;
	/**
	 * A planner round starts when nothing has changed for this many minutes while workers run, so that
	 * the planner looks at intents that need attention. 0 turns it off.
	 */
	plannerHeartbeatMinutes: number;
	/** Model for /security-review report, e.g. "anthropic/claude-sonnet-5-5". Omit to use the session's model. */
	reportModel?: string;
	/** "auto": the language of the request (docs/DESIGN.md §25); otherwise the English name of a language. */
	outputLanguage: string;
	/**
	 * Pause the run when the model API fails for the planner or a worker after opencode's own retries (a rate
	 * limit, a gateway error, a lost connection, a refused key): nothing runs until /security-review
	 * resume (docs/DESIGN.md §35). Off: a failed worker goes to the planner, and a failed round is tried again later.
	 */
	pauseOnProviderError: boolean;
	wakeDebounceMs: number;
	/** Upper bound for a single worker bash call, in seconds. Long waits go back to the planner instead. */
	workerBashTimeoutSeconds: number;
	/**
	 * Organization proxy that sandboxed commands must go through for outbound access. When omitted,
	 * HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY of the opencode process are used.
	 */
	upstreamProxy?: { http?: string; https?: string; noProxy?: string };
	/**
	 * false: new runs start without the sandbox and without asking (docs/DESIGN.md §15.5). Their bash
	 * commands, workers and browser are then not restricted by the approved policy. Runs already
	 * recorded with the sandbox keep it when resumed.
	 */
	sandbox: boolean;
	/**
	 * Linux: bubblewrap binary for the sandbox. Defaults to /usr/local/lib/opencode-security/bwrap when
	 * scripts/setup-ubuntu-bwrap.sh installed it, else the system bwrap.
	 */
	sandboxBwrapPath?: string;
	/**
	 * PEM files with certificate authorities the sandbox proxy should trust when it inspects HTTPS:
	 * the CA of a review target with a private certificate, or of a TLS-inspecting organization proxy.
	 */
	targetCaCerts: string[];
	/** Upper bound for one browser command of a worker, in seconds (docs/DESIGN.md §26.9). */
	browserCommandTimeoutSeconds: number;
	/** A worker's browser stops (state saved) after this many seconds without a command. */
	browserIdleTimeoutSeconds: number;
	/**
	 * The GhidraMCP server to use (docs/DESIGN.md §8): the path of its Unix socket, or an http:// URL.
	 * Omit to use the server found in $XDG_RUNTIME_DIR/ghidra-mcp (GHIDRA_MCP_SOCKET_DIR overrides the directory).
	 */
	ghidraServer?: string;
	/** Upper bound for one security_ghidra_call of a worker, in seconds. */
	ghidraCallTimeoutSeconds: number;
	/**
	 * What the run's activity record keeps (docs/DESIGN.md §30): "full" tool calls and messages,
	 * "commands" tool calls only, "off" nothing.
	 */
	activityLog: ActivityLevel;
	/** The key that opens the control panel in the opencode terminal UI, in opencode's key notation; "none" for no key (the command palette still has it). */
	panelShortcut: string;
	/**
	 * The browser of the user's login window (docs/DESIGN.md §26.7): "chromium", the downloaded Chromium
	 * (inside the sandbox on Linux), or "chrome", the installed Google Chrome (outside it, through its proxy).
	 */
	browserLoginChannel: "chromium" | "chrome";
	/** The login window closes on its own after this many minutes. */
	browserLoginTimeoutMinutes: number;
	/**
	 * true: new runs start in auto mode (docs/DESIGN.md §36). After the scope and the first rules are
	 * confirmed, a request nobody answers within autoModeWaitSeconds is answered by a reviewer model
	 * that follows what the user wrote, and a run paused by a model API failure is resumed by itself.
	 * /security-review auto on|off switches it for the live run.
	 */
	autoMode: boolean;
	/** Auto mode: how long a request waits for the user before it is answered automatically. */
	autoModeWaitSeconds: number;
	/** Auto mode: the reviewer's model, as "provider/model" or "provider/model#variant". Omit to use the front session's model. */
	autoModeModel?: string;
	/** Auto mode: thinking level of the reviewer, the id of a variant of its model such as "high". */
	autoModeThinking?: string;
}

export const DEFAULT_CONFIG: SecurityConfig = {
	maxWorkers: 8,
	workerTimeoutMinutes: 30,
	plannerTimeoutMinutes: 15,
	plannerHeartbeatMinutes: 10,
	workerWebTools: true,
	targetCaCerts: [],
	outputLanguage: "auto",
	pauseOnProviderError: true,
	sandbox: true,
	activityLog: "full",
	wakeDebounceMs: 2000,
	workerBashTimeoutSeconds: 300,
	browserCommandTimeoutSeconds: 60,
	browserIdleTimeoutSeconds: 600,
	ghidraCallTimeoutSeconds: 300,
	panelShortcut: "ctrl+]",
	browserLoginChannel: "chromium",
	browserLoginTimeoutMinutes: 15,
	autoMode: false,
	autoModeWaitSeconds: 30,
};

function readJson(path: string): Record<string, unknown> {
	if (!existsSync(path)) return {};
	try {
		const value = JSON.parse(readFileSync(path, "utf8"));
		return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
	} catch {
		return {};
	}
}

export function loadConfig(agentDir: string, projectConfigDir: string | undefined): { config: SecurityConfig; warnings: string[] } {
	const merged = {
		...readJson(join(agentDir, "opencode-security.json")),
		...(projectConfigDir ? readJson(join(projectConfigDir, "opencode-security.json")) : {}),
		// Explicit override file (CI, end-to-end tests); never written by opencode-security.
		...(process.env.OPENCODE_SECURITY_CONFIG ? readJson(process.env.OPENCODE_SECURITY_CONFIG) : {}),
	};
	const warnings: string[] = [];
	const config: SecurityConfig = { ...DEFAULT_CONFIG };
	const num = (key: keyof SecurityConfig, min: number, max: number) => {
		const v = merged[key];
		if (v === undefined) return;
		if (typeof v === "number" && Number.isInteger(v) && v >= min && v <= max) (config as unknown as Record<string, unknown>)[key] = v;
		else warnings.push(`opencode-security: ${key} must be an integer between ${min} and ${max}; using ${config[key]}`);
	};
	num("maxWorkers", 1, 8);
	num("workerTimeoutMinutes", 1, 240);
	num("plannerTimeoutMinutes", 1, 120);
	num("plannerHeartbeatMinutes", 0, 240);
	if (typeof merged.workerWebTools === "boolean") config.workerWebTools = merged.workerWebTools;
	for (const key of ["plannerModel", "workerModel", "autoModeModel"] as const) {
		const v = merged[key];
		if (typeof v === "string" && parseModel(v)) config[key] = v.trim();
		else if (v !== undefined) warnings.push(`opencode-security: ${key} must look like "provider/model-id" or "provider/model-id#variant"; using the session's model`);
	}
	for (const key of ["plannerThinking", "workerThinking", "autoModeThinking"] as const) {
		const v = merged[key];
		if (typeof v === "string" && /^[^\s#/]+$/.test(v.trim())) config[key] = v.trim();
		else if (v !== undefined) warnings.push(`opencode-security: ${key} must be the id of a model variant such as "high"; ignoring it`);
	}
	num("wakeDebounceMs", 0, 60000);
	num("workerBashTimeoutSeconds", 30, 3600);
	num("browserCommandTimeoutSeconds", 10, 600);
	num("browserIdleTimeoutSeconds", 60, 7200);
	num("ghidraCallTimeoutSeconds", 10, 1800);
	num("browserLoginTimeoutMinutes", 1, 120);
	num("autoModeWaitSeconds", 5, 3600);
	if (merged.browserLoginChannel === "chromium" || merged.browserLoginChannel === "chrome") config.browserLoginChannel = merged.browserLoginChannel;
	else if (merged.browserLoginChannel !== undefined) warnings.push('opencode-security: browserLoginChannel must be "chromium" or "chrome"; using "chromium"');
	if (typeof merged.autoMode === "boolean") config.autoMode = merged.autoMode;
	else if (merged.autoMode !== undefined) warnings.push("opencode-security: autoMode must be true or false; using false");
	if (typeof merged.ghidraServer === "string" && merged.ghidraServer.trim()) config.ghidraServer = merged.ghidraServer.trim();
	else if (merged.ghidraServer !== undefined) warnings.push("opencode-security: ghidraServer must be a socket path or an http:// URL; ignoring it");
	if (typeof merged.reportModel === "string" && /^[^/\s]+\/\S+$/.test(merged.reportModel.trim())) config.reportModel = merged.reportModel.trim();
	else if (merged.reportModel !== undefined) warnings.push('opencode-security: reportModel must look like "provider/model-id"; using the session model');
	if (Array.isArray(merged.targetCaCerts) && merged.targetCaCerts.every((p) => typeof p === "string" && p.trim()))
		config.targetCaCerts = (merged.targetCaCerts as string[]).map((p) => (p.startsWith("~/") ? join(homedir(), p.slice(2)) : p));
	else if (merged.targetCaCerts !== undefined) warnings.push("opencode-security: targetCaCerts must be a list of PEM file paths; ignoring it");
	if (merged.outputLanguage === "auto") config.outputLanguage = "auto";
	else if (languageName(merged.outputLanguage)) config.outputLanguage = languageName(merged.outputLanguage)!;
	else if (merged.outputLanguage !== undefined) warnings.push('opencode-security: outputLanguage must be "auto" or a language such as "ko", "en", or "Japanese"; using "auto"');
	if (merged.upstreamProxy !== undefined) {
		const u = merged.upstreamProxy as Record<string, unknown> | null;
		const fields = ["http", "https", "noProxy"] as const;
		if (u && typeof u === "object" && fields.some((f) => typeof u[f] === "string") && Object.keys(u).every((k) => (fields as readonly string[]).includes(k) && typeof u[k] === "string"))
			config.upstreamProxy = Object.fromEntries(fields.filter((f) => typeof u[f] === "string" && (u[f] as string).trim()).map((f) => [f, (u[f] as string).trim()]));
		else warnings.push('opencode-security: upstreamProxy must be an object with string fields "http", "https", "noProxy"; ignoring it');
	}
	if (typeof merged.sandboxBwrapPath === "string" && merged.sandboxBwrapPath.trim()) config.sandboxBwrapPath = merged.sandboxBwrapPath.trim();
	else if (merged.sandboxBwrapPath !== undefined) warnings.push("opencode-security: sandboxBwrapPath must be a path string; ignoring it");
	if (typeof merged.sandbox === "boolean") config.sandbox = merged.sandbox;
	else if (merged.sandbox !== undefined) warnings.push("opencode-security: sandbox must be true or false; using true");
	if (typeof merged.pauseOnProviderError === "boolean") config.pauseOnProviderError = merged.pauseOnProviderError;
	else if (merged.pauseOnProviderError !== undefined) warnings.push("opencode-security: pauseOnProviderError must be true or false; using true");
	if (typeof merged.panelShortcut === "string" && /^[^\s,]+$/.test(merged.panelShortcut.trim())) config.panelShortcut = merged.panelShortcut.trim().toLowerCase();
	else if (merged.panelShortcut !== undefined) warnings.push(`opencode-security: panelShortcut must be one key such as "ctrl+]" or "<leader>z", or "none"; using "${DEFAULT_CONFIG.panelShortcut}"`);
	if (ACTIVITY_LEVELS.includes(merged.activityLog as ActivityLevel)) config.activityLog = merged.activityLog as ActivityLevel;
	else if (merged.activityLog !== undefined) warnings.push('opencode-security: activityLog must be "full", "commands", or "off"; using "full"');
	return { config, warnings };
}

/** Settings for a working directory, from the usual places. */
export function loadConfigFor(cwd: string): { config: SecurityConfig; warnings: string[] } {
	const global = process.env.OPENCODE_CONFIG_DIR || join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "opencode");
	return loadConfig(global, join(cwd, ".opencode"));
}

/** "provider/model" or "provider/model#variant" as an opencode model reference. */
export interface RoleModel {
	providerID: string;
	id: string;
	variant?: string;
}

/**
 * The model of the planner's rounds or of the workers: the configured one, else the front session's.
 * The thinking setting of the role replaces the variant; without it the model keeps its own.
 */
export function roleModel(config: Pick<SecurityConfig, "plannerModel" | "workerModel" | "plannerThinking" | "workerThinking">, kind: "planner" | "worker", front: RoleModel | undefined): RoleModel | undefined {
	const base = parseModel(kind === "planner" ? config.plannerModel : config.workerModel) ?? front;
	if (!base) return undefined;
	const thinking = kind === "planner" ? config.plannerThinking : config.workerThinking;
	const variant = thinking ?? base.variant;
	return { providerID: base.providerID, id: base.id, ...(variant ? { variant } : {}) };
}

/** A catalog entry of opencode's model list, as far as the check needs it. */
export interface CatalogModel {
	providerID: string;
	id: string;
	variants?: ReadonlyArray<{ id: string }>;
}

/**
 * Why a role's model cannot be used, or undefined: opencode fails a session whose model or variant
 * it does not know, so this is checked before a run starts. "default" names the model's own settings.
 */
export function modelProblem(kind: "planner" | "worker" | "autoMode", model: RoleModel, catalog: readonly CatalogModel[], configured: { model: boolean; thinking: boolean }): string | undefined {
	const name = `${model.providerID}/${model.id}`;
	const entry = catalog.find((m) => m.providerID === model.providerID && m.id === model.id);
	if (!entry) return configured.model ? `${kind}Model "${name}" is not a model opencode has (see "opencode models")` : undefined;
	if (!model.variant || model.variant === "default") return undefined;
	const variants = (entry.variants ?? []).map((v) => v.id);
	if (variants.includes(model.variant)) return undefined;
	const from = configured.thinking ? `${kind}Thinking "${model.variant}"` : configured.model ? `the variant "${model.variant}" of ${kind}Model` : `the session's variant "${model.variant}"`;
	return `${from} is not available for ${name}; ${variants.length ? `its variants are: ${variants.join(", ")}` : "this model has no variants, so leave the thinking level out"}`;
}

export function parseModel(value: string | undefined): { providerID: string; id: string; variant?: string } | undefined {
	const m = /^([^/\s]+)\/([^#\s]+)(?:#(\S+))?$/.exec(String(value ?? "").trim());
	return m ? { providerID: m[1]!, id: m[2]!, ...(m[3] ? { variant: m[3] } : {}) } : undefined;
}
