// Which playwright-cli commands a worker may run through the browser tool (docs/DESIGN.md §26.4).
// The tool takes the command line as an argument list; opencode-security owns the session (name, start,
// configuration), so commands and flags that pick another browser, profile, or session are refused.

/** Commands passed to the browser session as they are. */
export const ALLOWED_COMMANDS = new Set([
	"goto", "type", "click", "dblclick", "fill", "drag", "drop", "hover", "select", "upload", "check", "uncheck",
	"snapshot", "find", "eval", "console", "dialog-accept", "dialog-dismiss", "resize",
	"go-back", "go-forward", "reload", "press", "keydown", "keyup", "mousemove", "mousedown", "mouseup", "mousewheel",
	"screenshot", "pdf", "tab-list", "tab-new", "tab-close", "tab-select",
	"state-load", "state-save", "cookie-list", "cookie-get", "cookie-set", "cookie-delete", "cookie-clear",
	"localstorage-list", "localstorage-get", "localstorage-set", "localstorage-delete", "localstorage-clear",
	"sessionstorage-list", "sessionstorage-get", "sessionstorage-set", "sessionstorage-delete", "sessionstorage-clear",
	"set-color-scheme", "set-reduced-motion", "set-forced-colors", "set-contrast", "set-media",
	"clear-color-scheme", "clear-reduced-motion", "clear-forced-colors", "clear-contrast", "clear-media",
	"requests", "request", "request-headers", "request-body", "response-headers", "response-body",
	"route", "route-list", "unroute", "network-state-set",
	"recording-start", "recording-stop", "tracing-start", "tracing-stop",
	"video-start", "video-stop", "video-chapter", "video-show-actions", "video-hide-actions",
	"generate-locator", "highlight", "run-code",
]);

/** Commands the session handles itself. */
export const SESSION_COMMANDS = new Set(["open", "close"]);

/** Refused commands, with the reason the worker sees. */
const REFUSED: Record<string, string> = {
	attach: "attaching to another browser is not allowed: its traffic would not go through the sandbox",
	detach: "only the session opencode-security opened is available",
	"delete-data": "opencode-security manages the browser profile",
	install: "installation is not allowed from a review",
	"install-browser": "installation is not allowed from a review",
	show: "the dashboard is not available in a review",
	tray: "the dashboard is not available in a review",
	list: "only the session opencode-security opened is available",
	"close-all": "use close",
	"kill-all": "use close",
	"config-print": "the session configuration holds the sandbox proxy credentials",
	"webmcp-list": "page-provided WebMCP tools are not used in a review",
	"webmcp-call": "page-provided WebMCP tools are not used in a review",
	"pause-at": "debugger commands are not available",
	resume: "debugger commands are not available",
	"step-over": "debugger commands are not available",
};

/** Flags that would choose another session, browser, profile, or configuration. */
const REFUSED_FLAG = /^(?:-s|--session|--config|--profile|--persistent|--headed|--browser|--extension|--cdp|--endpoint|--idle-timeout|--port|--host|--session-color|--no-tab-group)(?:=|$)/;
/** Flags that apply to every command (output form). */
const GLOBAL_FLAGS = new Set(["--raw", "--json"]);
const OPEN_FLAGS = /^(?:--mobile|--device(?:=.+)?)$/;

export type ParsedCommand =
	| { kind: "run"; command: string; args: string[] }
	| { kind: "open"; url?: string; mobile: boolean; device?: string; output: string[] }
	| { kind: "close" }
	| { kind: "help"; args: string[] };

export interface CommandPolicy {
	/** run-code executes Node code in the daemon; refused where the browser may use any Unix socket (Linux). */
	runCode: boolean;
}

export function defaultCommandPolicy(platform: NodeJS.Platform = process.platform): CommandPolicy {
	return { runCode: platform !== "linux" };
}

/** Check one browser command line. Throws an Error whose message the worker sees. */
export function parseCommand(args: unknown, policy: CommandPolicy = defaultCommandPolicy()): ParsedCommand {
	if (!Array.isArray(args) || !args.length || !args.every((a) => typeof a === "string")) throw new Error('args must be a non-empty list of strings, for example ["goto", "https://example.com/"]');
	const list = args as string[];
	for (const a of list) {
		if (REFUSED_FLAG.test(a)) throw new Error(`${a.split("=")[0]} is not allowed: opencode-security manages the browser session and its configuration`);
	}
	if (list.length === 1 && (list[0] === "--help" || list[0] === "-h")) return { kind: "help", args: list };
	const index = list.findIndex((a) => !a.startsWith("-"));
	if (index < 0) throw new Error("no command given; see browser(['--help'])");
	const command = list[index]!;
	const output = list.slice(0, index);
	for (const f of output) if (!GLOBAL_FLAGS.has(f)) throw new Error(`${f} is not allowed before the command (only --raw and --json are)`);
	const rest = list.slice(index + 1);
	if (rest.includes("--help") || rest.includes("-h")) return { kind: "help", args: [command, "--help"] };
	if (command in REFUSED) throw new Error(`${command} is not allowed: ${REFUSED[command]}`);
	if (command === "close") return { kind: "close" };
	if (command === "open") {
		const positional = rest.filter((a) => !a.startsWith("-"));
		for (const f of rest.filter((a) => a.startsWith("-"))) if (!OPEN_FLAGS.test(f)) throw new Error(`open accepts a URL, --mobile, and --device=<name> only (${f})`);
		if (positional.length > 1) throw new Error("open takes at most one URL");
		const device = rest.find((a) => a.startsWith("--device="))?.slice("--device=".length);
		return { kind: "open", ...(positional[0] ? { url: positional[0] } : {}), mobile: rest.includes("--mobile"), ...(device ? { device } : {}), output };
	}
	if (!ALLOWED_COMMANDS.has(command)) throw new Error(`unknown command "${command}"; see browser(['--help'])`);
	if (command === "run-code" && !policy.runCode)
		throw new Error("run-code is not allowed on Linux: it runs Node code in the browser daemon, which may use local Unix sockets there. Use eval (runs in the page) or the other commands.");
	return { kind: "run", command, args: list };
}
