// The worker's browser tool (docs/DESIGN.md §26.4): playwright-cli commands as an argument list, run in
// the worker's browser session. Every call checks that the policy in force still allows the browser.
import type { BrowserSession } from "./session.ts";

export const BROWSER_TOOL = "browser";

export interface BrowserToolDeps {
	/** The session, created on first use. Throws with a reason when the browser cannot run. */
	session(): Promise<BrowserSession>;
	/** Refusal reason when the policy in force does not allow the browser (recorded by the caller). */
	refusal(): string | undefined;
}

export function browserToolDescription(): string {
	return [
		"Drive this worker's headless Chromium with playwright-cli. args is the command line without \"playwright-cli\", one element per argument, e.g. [\"goto\",\"http://localhost:8080/\"], [\"click\",\"e15\"], [\"fill\",\"e3\",\"alice\"], [\"--raw\",\"eval\",\"document.cookie\"]. ['--help'] lists commands; [\"<command>\",\"--help\"] explains one.",
		"The browser opens on the first command and keeps cookies and pages between calls. Commands print the page URL and title and link a snapshot file (element refs such as e15); read it, or use find, instead of taking repeated snapshots. Relative file names (screenshot --filename, state-save) go to the browser directory inside your artifact directory.",
		"Its traffic follows the rules of engagement like your shell commands; refusals are listed after the output.",
	].join("\n");
}

export function browserToolDefinition(deps: BrowserToolDeps) {
	return {
		name: BROWSER_TOOL,
		label: "Browser",
		description: browserToolDescription(),
		parameters: {
			type: "object",
			properties: {
				args: { type: "array", items: { type: "string" }, minItems: 1, description: "playwright-cli arguments, e.g. [\"snapshot\"]" },
			},
			required: ["args"],
			additionalProperties: false,
		} as never,
		async execute(_toolCallId: string, params: { args?: unknown }, signal?: AbortSignal) {
			const refused = deps.refusal();
			if (refused) throw new Error(`opencode-security: ${refused}. The browser cannot be used now; continue with shell commands, or complete as blocked and say what the browser was needed for.`);
			const session = await deps.session();
			const text = await session.run(params?.args, signal);
			return { content: [{ type: "text" as const, text }], details: undefined };
		},
	};
}
