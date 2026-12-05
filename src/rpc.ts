// The RPC between the terminal UI plugin (src/tui/plugin.tsx) and the server plugin (src/plugin/server.ts).
// Plain JSON Schemas, so both sides can load this file without any other module.
const object = { type: "object", additionalProperties: true } as const;

export const SecurityRpc = {
	id: "opencode-security",
	methods: {
		/** The run of this directory as the terminal UI shows it; `client` marks a terminal UI as attached. */
		state: { input: object, output: object },
		/** The user's answer to a request: { id, answer }. */
		answer: { input: object, output: object },
		/** Switch rules and advisories of the policy in force on or off: { rules: {id: off}, advisories: {text: off} }. */
		toggle: { input: object, output: object },
		/** The runs of this directory, newest first: { runs: [{ id, status, live, request, findings }] }. */
		runs: { input: object, output: object },
		/** What deleting run { id } removes: { text } or { error }. Nothing is deleted. */
		deletion: { input: object, output: object },
		/** Delete run { id } after the user confirmed in the terminal UI: { message } or { error }. */
		deleteRun: { input: object, output: object },
		/** Start the web UI if needed and give its addresses: { text } or { error }. */
		web: { input: object, output: object },
	},
	events: {},
} as const;

export interface RpcRequest {
	id: number;
	kind: "questions" | "policy" | "decision" | "login";
	title: string;
	body: string;
	payload: Record<string, any>;
}

export interface RpcState {
	run: { id: number; status: string; live: boolean; paused: boolean; auto?: boolean } | null;
	/** One line for the prompt's footer; empty when there is nothing to show. */
	status: string;
	requests: RpcRequest[];
	policy: { version: number; rules: Array<{ id: string; text: string; disabled: boolean }>; advisories: Array<{ text: string; off: boolean }> } | null;
	overview: string;
	/** The web UI this opencode process serves for the directory. */
	web: { port: number } | null;
	/** The key that opens the control panel (panelShortcut of the settings); "none" for no key. */
	panelShortcut?: string;
}
