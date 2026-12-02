// Package paths and the node binary for helper processes.
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** Node for helper processes: this process's node, or "node" when running inside opencode (Bun). */
export function nodeBinary(): string {
	const exe = process.execPath;
	return /^node(\.exe)?$/i.test(basename(exe)) ? exe : (process.env.OPENCODE_SECURITY_NODE || "node");
}
