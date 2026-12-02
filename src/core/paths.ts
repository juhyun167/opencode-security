// Where the review record of a working directory lives.
import { join } from "node:path";

/** Review records live in a hidden directory so they stay out of the target's tree and out of default searches. */
export const DATA_DIR_NAME = ".opencode-security";

export function dataDir(cwd: string): string {
	return join(cwd, DATA_DIR_NAME);
}
export function dbPathOf(cwd: string): string {
	return join(dataDir(cwd), "security.db");
}
export function runDirOf(cwd: string, runId: number): string {
	return join(dataDir(cwd), "runs", String(runId));
}
/** Session bindings and sidecar sockets: never readable or writable by model-driven commands. */
export function controlDir(cwd: string): string {
	return join(dataDir(cwd), "control");
}

/** The review database and its WAL files: never writable by model-driven commands or tools. */
export function recordFiles(dbPath: string): string[] {
	return [dbPath, `${dbPath}-wal`, `${dbPath}-shm`];
}
