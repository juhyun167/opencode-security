// Where playwright-cli and its browsers are (docs/DESIGN.md §26.9). opencode-security pins @playwright/cli and
// runs the daemon and client of the playwright-core it depends on; browsers are downloaded separately.
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export interface PlaywrightCore {
	/** Package directory of playwright-core. */
	root: string;
	version: string;
	/** Daemon entry point (keeps the browser open between commands). */
	daemon: string;
	/** Client entry point (one command). */
	client: string;
}

let cached: PlaywrightCore | null | undefined;

/** The playwright-core that @playwright/cli uses, or undefined when the package is not installed. */
export function playwrightCore(): PlaywrightCore | undefined {
	if (cached !== undefined) return cached ?? undefined;
	try {
		const require = createRequire(import.meta.url);
		const cli = require.resolve("@playwright/cli/package.json");
		const corePkg = createRequire(cli).resolve("playwright-core/package.json");
		const root = dirname(corePkg);
		const version = String((JSON.parse(readFileSync(corePkg, "utf8")) as { version?: string }).version ?? "");
		const daemon = join(root, "lib", "entry", "cliDaemon.js");
		const client = join(root, "lib", "tools", "cli-client", "cli.js");
		cached = existsSync(daemon) && existsSync(client) ? { root, version, daemon, client } : null;
	} catch {
		cached = null;
	}
	return cached ?? undefined;
}

/** Playwright's browser download directory (PLAYWRIGHT_BROWSERS_PATH, else the platform cache). */
export function browsersDir(env: NodeJS.ProcessEnv = process.env): string {
	const configured = env.PLAYWRIGHT_BROWSERS_PATH;
	if (configured && configured !== "0") return configured;
	if (process.platform === "darwin") return join(homedir(), "Library", "Caches", "ms-playwright");
	return join(env.XDG_CACHE_HOME || join(homedir(), ".cache"), "ms-playwright");
}

/** Directory name of an installed browser build (for example chromium_headless_shell-1255), or undefined. */
export function installedBrowser(name: "chromium-headless-shell" | "chromium", core = playwrightCore()): string | undefined {
	if (!core) return undefined;
	try {
		const browsers = (JSON.parse(readFileSync(join(core.root, "browsers.json"), "utf8")) as { browsers: Array<{ name: string; revision: string }> }).browsers;
		const b = browsers.find((x) => x.name === name);
		if (!b) return undefined;
		const dir = join(browsersDir(), `${name.replace(/-/g, "_")}-${b.revision}`);
		return existsSync(join(dir, "INSTALLATION_COMPLETE")) ? dir : undefined;
	} catch {
		return undefined;
	}
}

export type BrowserAvailability = { ok: true; version: string } | { ok: false; reason: string };

const SETUP_HINT = "run `npm run setup-browser` in the opencode-security package directory";

/** Whether workers can use the headless browser on this machine. */
export function browserAvailability(): BrowserAvailability {
	if (process.platform !== "darwin" && process.platform !== "linux") return { ok: false, reason: `the browser is supported on macOS and Linux only (this is ${process.platform})` };
	const core = playwrightCore();
	if (!core) return { ok: false, reason: `@playwright/cli is not installed (npm install in the opencode-security package directory)` };
	if (!installedBrowser("chromium-headless-shell", core)) return { ok: false, reason: `the headless Chromium for playwright-core ${core.version} is not downloaded; ${SETUP_HINT}` };
	return { ok: true, version: core.version };
}

/** Where Playwright's "chrome" channel finds Google Chrome (stable). */
export function chromeExecutable(platform: NodeJS.Platform = process.platform): string | undefined {
	if (platform === "darwin") return "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
	if (platform === "linux") return "/opt/google/chrome/chrome";
	return undefined;
}

/** Whether the user's login browser (Chromium with a window, docs/DESIGN.md §26.7) can be started. */
export function loginBrowserAvailability(channel: string, platform: NodeJS.Platform = process.platform, exists: (p: string) => boolean = existsSync): BrowserAvailability {
	const base = browserAvailability();
	if (!base.ok) return base;
	if (channel === "chromium" && !installedBrowser("chromium")) return { ok: false, reason: `Chromium with a window is not downloaded; ${SETUP_HINT}` };
	if (channel === "chrome") {
		const chrome = chromeExecutable(platform);
		if (!chrome || !exists(chrome))
			return { ok: false, reason: `Google Chrome is not installed${chrome ? ` (${chrome})` : ""}, and the setting browserLoginChannel is "chrome". Install Google Chrome, or set browserLoginChannel to "chromium"` };
	}
	return base;
}
