// Runs a shell command as a child process: the LocalRunner the sandbox wraps (src/sandbox/runtime.ts).
import { spawn } from "node:child_process";
import type { LocalRunner, SandboxExecOptions } from "./runtime.ts";

export interface LocalRunOptions extends SandboxExecOptions {
	/** Data for the command's stdin; without it stdin is closed. */
	stdin?: NodeJS.ReadableStream;
	/** Called with the child once it started (signals are forwarded through it). */
	onSpawn?: (kill: (signal: NodeJS.Signals) => void) => void;
}

/** A runner that starts `shell -c command` in its own process group, so a stop reaches every descendant. */
export function localRunner(shell = "/bin/bash"): LocalRunner {
	return (command: string, cwd: string, options: LocalRunOptions) =>
		new Promise((resolve, reject) => {
			const child = spawn(shell, ["-c", command], { cwd, env: options.env ?? process.env, detached: true, stdio: [options.stdin ? "pipe" : "ignore", "pipe", "pipe"] });
			const kill = (signal: NodeJS.Signals) => {
				try {
					if (child.pid) process.kill(-child.pid, signal);
				} catch {
					// already gone
				}
			};
			options.onSpawn?.(kill);
			if (options.stdin && child.stdin) {
				options.stdin.pipe(child.stdin);
				child.stdin.on("error", () => {});
			}
			child.stdout?.on("data", (d: Buffer) => options.onData(d));
			child.stderr?.on("data", (d: Buffer) => options.onData(d));
			let timer: ReturnType<typeof setTimeout> | undefined;
			if (options.timeout && options.timeout > 0) timer = setTimeout(() => kill("SIGKILL"), options.timeout * 1000);
			const onAbort = () => kill("SIGKILL");
			options.signal?.addEventListener("abort", onAbort, { once: true });
			child.on("error", (error) => {
				if (timer) clearTimeout(timer);
				reject(error);
			});
			child.on("close", (code, signal) => {
				if (timer) clearTimeout(timer);
				options.signal?.removeEventListener("abort", onAbort);
				resolve({ exitCode: code ?? (signal ? 128 + 9 : null) });
			});
		});
}
