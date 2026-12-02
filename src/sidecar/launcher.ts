// Files the launcher needs (docs/DESIGN.md §4.8): the pisec-shell script opencode runs instead of the
// shell while a run is live, and one binding file per session whose commands must run in the sandbox.
import { createHash } from "node:crypto";
import { tmpdir, userInfo } from "node:os";
import { chmodSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { controlDir } from "../core/paths.ts";

const quote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
const SHELL_CLIENT = join(dirname(fileURLToPath(import.meta.url)), "shell.mjs");

export function launcherPath(cwd: string): string {
	return join(controlDir(cwd), "pisec-shell");
}

function safe(sessionId: string): string {
	if (!/^[A-Za-z0-9_-]{1,120}$/.test(sessionId)) throw new Error(`unexpected session id: ${sessionId}`);
	return sessionId;
}

export function bindingFile(cwd: string, sessionId: string): string {
	return join(controlDir(cwd), "sessions", `${safe(sessionId)}.json`);
}

/** Sockets live in a private directory under the temp dir: a Unix socket path must stay short. */
export function socketPath(cwd: string, sessionId: string): string {
	const dir = join(tmpdir(), `ocsec-${userInfo().uid}`);
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	return join(dir, `${createHash("sha256").update(`${cwd}\0${safe(sessionId)}`).digest("hex").slice(0, 20)}.sock`);
}

/**
 * Write the launcher. A session without a binding file gets the real shell (OCSEC_REAL_SHELL, set by
 * the plugin's shell hook); a bound session's command goes to its sandbox host, or does not run.
 */
export function writeLauncher(cwd: string, node: string): string {
	const dir = controlDir(cwd);
	mkdirSync(join(dir, "sessions"), { recursive: true });
	const path = launcherPath(cwd);
	writeFileSync(
		path,
		`#!/bin/sh
# opencode-security: runs the shell commands of sessions bound to a security review in their sandbox.
b=${quote(join(dir, "sessions"))}/"\${OPENCODE_SESSION_ID:-none}".json
if [ -n "\${OPENCODE_SESSION_ID:-}" ] && [ -f "$b" ]; then
  exec ${quote(node)} --no-warnings ${quote(SHELL_CLIENT)} "$b" "$@"
fi
exec "\${OCSEC_REAL_SHELL:-/bin/sh}" "$@"
`,
	);
	chmodSync(path, 0o755);
	return path;
}

export function writeBinding(cwd: string, sessionId: string, socket: string): void {
	const file = bindingFile(cwd, sessionId);
	mkdirSync(dirname(file), { recursive: true });
	writeFileSync(file, JSON.stringify({ socket }));
}

export function removeBinding(cwd: string, sessionId: string): void {
	rmSync(bindingFile(cwd, sessionId), { force: true });
}

export function hasBinding(cwd: string, sessionId: string): boolean {
	return existsSync(bindingFile(cwd, sessionId));
}
