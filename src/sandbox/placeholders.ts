// Protective placeholders of the working directory on Linux (docs/DESIGN.md §29).
//
// The sandbox runtime keeps a command from creating dangerous paths (.bashrc, .gitconfig, .vscode,
// .claude/commands, ...) by mounting over them. Those that do not exist it creates for the length of
// the command and removes afterwards, and it counts running commands per process only. opencode-security
// runs the planner and every worker as separate processes in one directory, so one process removed
// a placeholder that another had just planned to mount, and that command failed to start ("bwrap:
// Can't get type of source ..."). Here the placeholders are made before the runtime looks, so it
// finds them as ordinary paths and neither makes nor removes them, and they are removed once no
// process of any kind still runs a command in the directory.
import { closeSync, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, rmdirSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";

/** Files the runtime protects in the working directory (its DANGEROUS_FILES). */
export const PLACEHOLDER_FILES = [".gitconfig", ".gitmodules", ".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile", ".ripgreprc", ".mcp.json"];
/** Directories it protects (its dangerous directories, without .git, which is not made). */
export const PLACEHOLDER_DIRS = [".vscode", ".idea", ".claude/commands", ".claude/agents"];

export interface Lease {
	release(): void;
}

const NO_LEASE: Lease = { release() {} };
const LOCK_STALE_MS = 10_000;
const LOCK_TIMEOUT_MS = 5_000;

function pause(ms: number): void {
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function alive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === "EPERM";
	}
}

function exists(path: string): boolean {
	try {
		lstatSync(path);
		return true;
	} catch {
		return false;
	}
}

/** Directory shared by every process that runs commands in `cwd`. */
export function registryDir(cwd: string, base = "/tmp"): string {
	const root = existsSync(base) ? base : tmpdir();
	const uid = process.getuid?.() ?? 0;
	return join(root, `ocsec-ph-${uid}-${createHash("sha256").update(resolve(cwd)).digest("hex").slice(0, 16)}`);
}

let counter = 0;
const held = new Set<Lease>();
let exitHooked = false;

/**
 * Make the placeholders of `cwd` that are missing and register one running command. The lease's
 * release() removes the ones made here when it was the last running command of any process. Does
 * nothing but return an empty lease off Linux, or where nothing can be made (a read-only directory:
 * the runtime then reports what it cannot mount, as before).
 */
export function acquirePlaceholders(cwd: string = process.cwd(), options: { platform?: NodeJS.Platform; base?: string } = {}): Lease {
	if ((options.platform ?? process.platform) !== "linux") return NO_LEASE;
	const dir = registryDir(cwd, options.base);
	const marker = `${process.pid}.${++counter}`;
	try {
		withLock(dir, () => {
			pruneDead(dir);
			const made = readMade(dir);
			for (const rel of [...PLACEHOLDER_DIRS, ...PLACEHOLDER_FILES]) {
				const path = join(resolve(cwd), rel);
				if (exists(path)) continue;
				// The first missing component is what the runtime would make, and what is removed again.
				const parts = rel.split("/");
				let at = resolve(cwd);
				for (const part of parts) {
					at = join(at, part);
					if (exists(at)) continue;
					if (PLACEHOLDER_DIRS.includes(rel) || at !== path) mkdirSync(at);
					else closeSync(openSync(at, "wx"));
					made.add(at);
				}
			}
			writeFileSync(join(dir, "made.json"), JSON.stringify([...made]));
			writeFileSync(join(dir, `run-${marker}`), "");
		});
	} catch {
		return NO_LEASE;
	}
	let released = false;
	const lease: Lease = {
		release() {
			if (released) return;
			released = true;
			held.delete(lease);
			try {
				withLock(dir, () => {
					rmSync(join(dir, `run-${marker}`), { force: true });
					pruneDead(dir);
					if (readdirSync(dir).some((f) => f.startsWith("run-"))) return;
					removeMade(dir);
				});
				try {
					rmdirSync(dir); // only when empty: a command registered meanwhile keeps it
				} catch {
					/* in use */
				}
			} catch {
				/* the next command's lock or the exit hook tries again */
			}
		},
	};
	held.add(lease);
	if (!exitHooked) {
		exitHooked = true;
		process.on("exit", () => {
			for (const l of [...held]) l.release();
		});
	}
	return lease;
}

/** Release every lease held by this process (a stopped sandbox). */
export function releaseAllPlaceholders(): void {
	for (const l of [...held]) l.release();
}

function withLock(dir: string, fn: () => void): void {
	const lock = join(dir, "lock");
	const deadline = Date.now() + LOCK_TIMEOUT_MS;
	for (;;) {
		try {
			// The registry is removed with the last command, so it may vanish between these two.
			mkdirSync(dir, { recursive: true, mode: 0o700 });
			mkdirSync(lock);
			break;
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			if (code === "ENOENT") continue;
			if (code !== "EEXIST") throw error;
			try {
				if (Date.now() - statSync(lock).mtimeMs > LOCK_STALE_MS) rmdirSync(lock);
			} catch {
				/* released meanwhile */
			}
			if (Date.now() > deadline) throw new Error("placeholder lock timed out");
			pause(5);
		}
	}
	try {
		fn();
	} finally {
		try {
			rmdirSync(lock);
		} catch {
			/* removed as stale */
		}
	}
}

function pruneDead(dir: string): void {
	for (const f of readdirSync(dir)) {
		const m = /^run-(\d+)\./.exec(f);
		if (m && !alive(Number(m[1]))) rmSync(join(dir, f), { force: true });
	}
}

function readMade(dir: string): Set<string> {
	try {
		return new Set(JSON.parse(readFileSync(join(dir, "made.json"), "utf8")) as string[]);
	} catch {
		return new Set();
	}
}

/** Remove what was made, deepest first, and only what is still empty (anything written into it stays). */
function removeMade(dir: string): void {
	const made = [...readMade(dir)].sort((a, b) => b.split(sep).length - a.split(sep).length);
	for (const path of made) {
		try {
			const st = lstatSync(path);
			if (st.isFile() && st.size === 0) unlinkSync(path);
			else if (st.isDirectory() && readdirSync(path).length === 0) rmdirSync(path);
		} catch {
			/* gone already */
		}
	}
	rmSync(join(dir, "made.json"), { force: true });
}

/** For tests: a fresh registry base directory. */
export function testBase(): string {
	return mkdtempSync(join(tmpdir(), "ocsec-ph-test-"));
}
