#!/usr/bin/env node
// opencode-security: everything `npm install` sets up after the dependencies are in place.
//
//   1. patch the sandbox runtime (scripts/patch-srt.mjs; never fails the install)
//   2. build the web UI page into dist/web (scripts/build-web.mjs)
//   3. download the headless Chromium of the workers' browser tool and the Chromium with a window of
//      the user's logins (scripts/setup-browser.mjs); skipped when already downloaded
//   4. Linux: the steps that need root, after one confirmation on the terminal
//        - sandbox tools (bubblewrap, socat, ripgrep) through apt-get when missing
//        - the dedicated bubblewrap of scripts/setup-ubuntu-bwrap.sh when AppArmor restricts user namespaces
//        - system libraries of the browser when the downloaded browser is missing some
//      sudo asks for the password itself on the terminal; this script never sees it. Without a
//      terminal (CI, background installs) the steps are only printed.
//
// Only step 1 can affect the exit code, and it never fails. Everything else warns and continues.
//
// Environment:
//   OPENCODE_SECURITY_SKIP_BROWSER=1  do not download the browser
//   OPENCODE_SECURITY_SKIP_SUDO=1     do not run the root steps; print them instead
//   OPENCODE_SECURITY_AUTO_SUDO=1     run the root steps without asking (sudo may still ask for the password)
//   CI                                as OPENCODE_SECURITY_SKIP_BROWSER=1 and OPENCODE_SECURITY_SKIP_SUDO=1
import { spawnSync } from "node:child_process";
import { closeSync, createReadStream, existsSync, openSync, readdirSync, readFileSync, statSync, writeSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const DEDICATED_BWRAP = "/usr/local/lib/opencode-security/bwrap";
const BWRAP_PROFILE = "/etc/apparmor.d/opencode-security-bwrap";
const PROMPT_TIMEOUT_MS = 120_000;
const BROWSERS = ["chromium-headless-shell", "chromium"];

const flag = (name) => /^(1|true|yes)$/i.test(process.env[name] ?? "");
const ci = Boolean(process.env.CI) && process.env.CI !== "false";
const log = (msg) => console.log(`opencode-security: ${msg}`);
const warn = (msg) => console.warn(`opencode-security: ${msg}`);

function runNode(script, args = []) {
	return spawnSync(process.execPath, [join(HERE, script), ...args], { stdio: "inherit" }).status ?? 1;
}

function commandPath(name) {
	const r = spawnSync("sh", ["-c", `command -v ${name}`], { encoding: "utf8" });
	if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
	for (const dir of ["/usr/sbin", "/sbin"]) if (existsSync(join(dir, name))) return join(dir, name);
	return undefined;
}

function output(cmd, args) {
	const r = spawnSync(cmd, args, { encoding: "utf8" });
	return r.status === 0 ? `${r.stdout}${r.stderr}`.trim() : undefined;
}

// ---- web UI ----------------------------------------------------------------------------------

function buildWeb() {
	try {
		createRequire(import.meta.url).resolve("esbuild");
	} catch {
		warn("esbuild is not installed (dependencies were installed without the development ones); the web UI page was not built. Run `npm install` and `npm run build` to build it");
		return;
	}
	if (runNode("build-web.mjs") !== 0) warn("the web UI page could not be built; the install continues. Retry with `npm run build`");
}

// ---- browsers ---------------------------------------------------------------------------------

function playwrightCore() {
	try {
		const require = createRequire(import.meta.url);
		return dirname(createRequire(require.resolve("@playwright/cli/package.json")).resolve("playwright-core/package.json"));
	} catch {
		return undefined;
	}
}

function browsersDir() {
	const configured = process.env.PLAYWRIGHT_BROWSERS_PATH;
	if (configured && configured !== "0") return configured;
	if (process.platform === "darwin") return join(homedir(), "Library", "Caches", "ms-playwright");
	return join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "ms-playwright");
}

/** Download directory of a browser build, and whether its download completed. */
function browserDir(core, name) {
	try {
		const b = JSON.parse(readFileSync(join(core, "browsers.json"), "utf8")).browsers.find((x) => x.name === name);
		if (!b) return undefined;
		const dir = join(browsersDir(), `${name.replace(/-/g, "_")}-${b.revision}`);
		return { dir, installed: existsSync(join(dir, "INSTALLATION_COMPLETE")) };
	} catch {
		return undefined;
	}
}

function setupBrowsers(core) {
	if (flag("OPENCODE_SECURITY_SKIP_BROWSER") || ci) {
		log("browser download skipped; run `npm run setup-browser` later");
		return;
	}
	if (process.platform !== "darwin" && process.platform !== "linux") {
		log(`the browser is supported on macOS and Linux only; skipped on ${process.platform}`);
		return;
	}
	if (!core) {
		warn("@playwright/cli is not installed; browser download skipped");
		return;
	}
	if (BROWSERS.every((name) => browserDir(core, name)?.installed)) {
		log("browser already downloaded");
		return;
	}
	if (runNode("setup-browser.mjs") !== 0) warn("browser download failed; the install continues. Retry with `npm run setup-browser`");
}

/** Linux: whether a downloaded browser binary misses shared libraries (ldd reports "not found"). */
function browserMissesLibraries(core) {
	if (!core || !commandPath("ldd")) return false;
	const binaries = { "chromium-headless-shell": "chrome-headless-shell", chromium: "chrome" };
	for (const name of BROWSERS) {
		const b = browserDir(core, name);
		if (!b?.installed) continue;
		const bin = findFile(b.dir, binaries[name], 3);
		if (bin && /not found/.test(output("ldd", [bin]) ?? "")) return true;
	}
	return false;
}

function findFile(dir, name, depth) {
	let entries;
	try {
		entries = readdirSync(dir);
	} catch {
		return undefined;
	}
	for (const entry of entries) {
		const p = join(dir, entry);
		let st;
		try {
			st = statSync(p);
		} catch {
			continue;
		}
		if (st.isFile() && entry === name) return p;
		if (st.isDirectory() && depth > 0) {
			const found = findFile(p, name, depth - 1);
			if (found) return found;
		}
	}
	return undefined;
}

// ---- root steps (Linux) -----------------------------------------------------------------------

function apparmorRestrictsUserns() {
	try {
		if (readFileSync("/proc/sys/kernel/apparmor_restrict_unprivileged_userns", "utf8").trim() === "1") return true;
	} catch {}
	return existsSync("/etc/apparmor.d/bwrap-userns-restrict");
}

function dedicatedBwrapCurrent() {
	if (!existsSync(DEDICATED_BWRAP) || !existsSync(BWRAP_PROFILE)) return false;
	const system = commandPath("bwrap");
	if (!system) return true;
	return output(system, ["--version"]) === output(DEDICATED_BWRAP, ["--version"]);
}

/** The root steps this machine needs: { title, detail, argv } run as `sudo argv...`. */
function rootSteps(core) {
	if (process.platform !== "linux") return [];
	const steps = [];
	const missing = ["bwrap", "socat", "rg"].filter((c) => !commandPath(c));
	const apt = commandPath("apt-get");
	if (missing.length && apt) {
		const pkgs = { bwrap: "bubblewrap", socat: "socat", rg: "ripgrep" };
		const names = missing.map((c) => pkgs[c]);
		steps.push({ title: `install sandbox tools: ${names.join(", ")}`, detail: `apt-get install -y ${names.join(" ")}`, argv: [apt, "install", "-y", ...names] });
	} else if (missing.length) {
		warn(`the Linux sandbox needs ${missing.join(", ")}; install bubblewrap, socat, and ripgrep with your package manager`);
	}
	const bwrapComing = commandPath("bwrap") || (missing.includes("bwrap") && apt);
	if (bwrapComing && commandPath("apparmor_parser") && apparmorRestrictsUserns() && !dedicatedBwrapCurrent())
		steps.push({
			title: "install the dedicated bubblewrap for the review sandbox (AppArmor restricts user namespaces here)",
			detail: `copies bwrap to ${DEDICATED_BWRAP} and adds the AppArmor profile ${BWRAP_PROFILE}; /usr/bin/bwrap and sysctls stay unchanged`,
			argv: ["sh", join(HERE, "setup-ubuntu-bwrap.sh")],
		});
	if (apt && browserMissesLibraries(core))
		steps.push({
			title: "install the system libraries of the downloaded browser",
			detail: "playwright install-deps (apt-get)",
			argv: [process.execPath, join(core, "cli.js"), "install-deps", ...BROWSERS],
		});
	return steps;
}

function printManual(steps) {
	warn("these steps need root; run them yourself:");
	for (const s of steps) console.warn(`  sudo ${s.argv.join(" ")}    # ${s.title}`);
}

function openTty() {
	try {
		return openSync("/dev/tty", "r+");
	} catch {
		return undefined;
	}
}

/** Ask y/N on the terminal; resolves false on timeout or anything but y/yes. */
function confirm(fd, question) {
	return new Promise((resolve) => {
		const input = createReadStream(null, { fd, autoClose: false });
		const rl = createInterface({ input, terminal: false });
		const done = (answer) => {
			clearTimeout(timer);
			rl.close();
			input.destroy();
			resolve(answer);
		};
		const timer = setTimeout(() => {
			writeSync(fd, "\n(no answer; skipped)\n");
			done(false);
		}, PROMPT_TIMEOUT_MS);
		writeSync(fd, question);
		rl.once("line", (line) => done(/^y(es)?$/i.test(line.trim())));
		rl.once("close", () => done(false));
	});
}

async function runRootSteps(core) {
	const steps = rootSteps(core);
	if (!steps.length) return;
	if (flag("OPENCODE_SECURITY_SKIP_SUDO") || ci || !commandPath("sudo")) return printManual(steps);
	const isRoot = process.getuid?.() === 0;
	const fd = openTty();
	if (fd === undefined) return printManual(steps);
	try {
		const say = (s) => writeSync(fd, s);
		say("\nopencode-security: this machine needs the following root steps:\n");
		steps.forEach((s, i) => say(`  ${i + 1}. ${s.title}\n     ${s.detail}\n`));
		if (!flag("OPENCODE_SECURITY_AUTO_SUDO")) {
			const yes = await confirm(fd, `Run them now with sudo${isRoot ? "" : " (sudo asks for your password)"}? [y/N] `);
			if (!yes) {
				say("opencode-security: skipped.\n");
				return printManual(steps);
			}
		}
		const failed = [];
		if (!isRoot && spawnSync("sudo", ["-v"], { stdio: [fd, fd, fd] }).status !== 0) {
			// password not accepted: do not ask again for every step
			say("opencode-security: sudo did not authenticate; skipped.\n");
			return printManual(steps);
		}
		for (const s of steps) {
			say(`\nopencode-security: ${s.title}\n`);
			const argv = isRoot ? s.argv : ["sudo", ...s.argv];
			const r = spawnSync(argv[0], argv.slice(1), { stdio: [fd, fd, fd] });
			if (r.status !== 0) {
				failed.push(s);
				say(`opencode-security: failed (exit ${r.status ?? r.signal}); continuing\n`);
			}
		}
		if (failed.length) printManual(failed);
	} finally {
		closeSync(fd);
	}
}

// ---- main -------------------------------------------------------------------------------------

runNode("patch-srt.mjs");
try {
	buildWeb();
	const core = playwrightCore();
	setupBrowsers(core);
	await runRootSteps(core);
} catch (error) {
	warn(`setup step failed: ${error?.message ?? error}; the install continues`);
}
