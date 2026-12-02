// One browser command, sent to a session's sandbox host (src/sidecar/host.ts) by the security_browser tool.
import { connect } from "node:net";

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
