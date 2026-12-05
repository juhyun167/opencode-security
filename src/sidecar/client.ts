// Requests to a session's sandbox host (src/sidecar/host.ts): one browser command of the security_browser
// tool, or the user's login window.
import { connect } from "node:net";
import type { LoginCheck, LoginResult } from "../browser/login.ts";

/** The login window's settings that the plugin decides; the host adds its sandbox, proxy mode, and node. */
export interface LoginRequestOptions {
	name: string;
	url: string;
	checkUrl?: string;
	dir: string;
	observe: boolean;
	channel: "chromium" | "chrome";
	timeoutMs: number;
}

export function browserRequest(socketPath: string, args: unknown, signal?: AbortSignal): Promise<string> {
	return new Promise((resolve, reject) => {
		const socket = connect(socketPath);
		let buffer = "";
		let settled = false;
		const done = (error: Error | undefined, text?: string) => {
			if (settled) return;
			settled = true;
			socket.destroy();
			if (error) reject(error);
			else resolve(text ?? "");
		};
		signal?.addEventListener("abort", () => done(new Error("the browser command was stopped")), { once: true });
		socket.on("error", (error) => done(new Error(`opencode-security: the sandbox host of this session is not reachable (${error.message}); the browser cannot be used`)));
		socket.on("connect", () => socket.write(`${JSON.stringify({ browser: args, command: "", cwd: "", env: {} })}\n`));
		socket.on("data", (chunk) => {
			buffer += chunk.toString("utf8");
			const nl = buffer.indexOf("\n");
			if (nl < 0) return;
			try {
				const frame = JSON.parse(buffer.slice(0, nl)) as { t: string; text?: string; message?: string };
				if (frame.t === "r") done(undefined, frame.text);
				else done(new Error(frame.message ?? "the browser command failed"));
			} catch {
				done(new Error("the sandbox host answered with something else than a result"));
			}
		});
		socket.on("close", () => done(new Error("the sandbox host closed the connection before the browser command ended")));
	});
}

/** What the login window asks the user while it is open (src/browser/login.ts LoginOptions). */
export interface LoginHandlers {
	waitForUser(): Promise<boolean | { message: string }>;
	onCheckFailed(check: LoginCheck): Promise<"retry" | "save" | "cancel">;
}

/**
 * The user's login window, opened by a session's sandbox host (docs/DESIGN.md §26.7). The host asks
 * back while the window is open ({ t: "ask" }); each question is answered with one line.
 */
export function loginRequest(socketPath: string, login: LoginRequestOptions, handlers: LoginHandlers, signal?: AbortSignal): Promise<LoginResult> {
	return new Promise((resolve, reject) => {
		const socket = connect(socketPath);
		let buffer = "";
		let settled = false;
		const done = (error: Error | undefined, result?: LoginResult) => {
			if (settled) return;
			settled = true;
			socket.destroy();
			if (error) reject(error);
			else resolve(result!);
		};
		signal?.addEventListener("abort", () => done(new Error("the login was stopped")), { once: true });
		socket.on("error", (error) => done(new Error(`the sandbox host of the run is not reachable (${error.message}); the login window cannot be opened`)));
		socket.on("connect", () => socket.write(`${JSON.stringify({ login, command: "", cwd: "", env: {} })}\n`));
		const reply = (answer: unknown) => {
			if (!socket.destroyed) socket.write(`${JSON.stringify({ answer })}\n`);
		};
		socket.on("data", (chunk) => {
			buffer += chunk.toString("utf8");
			for (let nl = buffer.indexOf("\n"); nl >= 0; nl = buffer.indexOf("\n")) {
				const line = buffer.slice(0, nl);
				buffer = buffer.slice(nl + 1);
				let frame: { t: string; step?: string; check?: LoginCheck; result?: LoginResult; message?: string };
				try {
					frame = JSON.parse(line);
				} catch {
					return done(new Error("the sandbox host answered with something else than a result"));
				}
				if (frame.t === "ask" && frame.step === "wait") void handlers.waitForUser().then(reply, () => reply(false));
				else if (frame.t === "ask" && frame.step === "check") void handlers.onCheckFailed(frame.check!).then(reply, () => reply("cancel"));
				else if (frame.t === "r") done(undefined, frame.result);
				else done(new Error(frame.message ?? "the login window failed"));
			}
		});
		socket.on("close", () => done(new Error("the sandbox host closed the connection before the login ended")));
	});
}
