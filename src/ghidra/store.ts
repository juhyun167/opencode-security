// opencode-security's Ghidra directory (docs/DESIGN.md §8.3): <cwd>/.opencode-security/ghidra/store
// holds the copies of the binaries workers analyze, one directory per content hash. A copy is what
// the Ghidra server imports, so the target's own files are never opened by it, and the directory
// names are the list of programs this review directory may use in the server's shared project.
import { createHash } from "node:crypto";
import { constants, copyFileSync, createReadStream, existsSync, mkdirSync, readdirSync, renameSync, statSync, unlinkSync } from "node:fs";
import { basename, join, relative, sep } from "node:path";

export const GHIDRA_DIR_NAME = "ghidra";
/** The folder of the server's project that holds every program opencode-security imported. */
export const PROJECT_FOLDER = "/opencode-security";

export async function sha256File(path: string): Promise<string> {
	const hash = createHash("sha256");
	for await (const chunk of createReadStream(path)) hash.update(chunk as Buffer);
	return hash.digest("hex");
}

export interface AnalysisCopy {
	/** The file the server imports. */
	copy: string;
	sha256: string;
	name: string;
	/** An earlier copy of the same content was reused. */
	reused: boolean;
}

/**
 * The copy of `file` that Ghidra imports: <store>/<sha256>/<name>. Identical contents share one copy
 * whatever the file is called. A file already inside the store is used as it is.
 */
export async function analysisCopy(file: string, storeDir: string): Promise<AnalysisCopy> {
	const st = statSync(file);
	if (!st.isFile()) throw new Error(`${file} is not a regular file`);
	const rel = relative(storeDir, file);
	if (!rel.startsWith("..") && rel.split(sep).length === 2) return { copy: file, sha256: rel.split(sep)[0]!, name: basename(file), reused: true };
	const sha256 = await sha256File(file);
	const dir = join(storeDir, sha256);
	mkdirSync(dir, { recursive: true });
	const name = basename(file).replace(/[^\w.+-]/g, "_") || "input";
	const target = join(dir, name);
	const existing = readdirSync(dir).find((n) => !n.startsWith("."));
	if (existing) return { copy: join(dir, existing), sha256, name: existing, reused: true };
	// Two workers may copy the same file at once: each writes its own temporary file, then one rename wins.
	const tmp = join(dir, `.${name}.${process.pid}.${Date.now()}.tmp`);
	try {
		copyFileSync(file, tmp, constants.COPYFILE_FICLONE);
		if (!existsSync(target)) renameSync(tmp, target);
	} finally {
		try {
			unlinkSync(tmp);
		} catch {
			// renamed, or never written
		}
	}
	return { copy: target, sha256, name, reused: false };
}

/** The project path of a stored copy. */
export function programPath(copy: Pick<AnalysisCopy, "sha256" | "name">): string {
	return `${PROJECT_FOLDER}/${copy.sha256}/${copy.name}`;
}

/**
 * Why a program path is outside what this review directory may use, or undefined when it is inside:
 * /opencode-security/<sha256>/<name>, with a copy of that content in this directory's store.
 */
export function programRefusal(program: string, storeDir: string): string | undefined {
	const m = /^\/opencode-security\/([0-9a-f]{64})\/([^/]+)$/.exec(program);
	if (!m || m[2] === "." || m[2] === "..") return `"${program}" is not a program opened with security_ghidra_open (those are ${PROJECT_FOLDER}/<sha256>/<name>)`;
	if (!existsSync(join(storeDir, m[1]!, m[2]!))) return `"${program}" was not opened in this review directory; open the binary with security_ghidra_open first`;
	return undefined;
}
