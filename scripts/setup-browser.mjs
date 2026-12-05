#!/usr/bin/env node
// opencode-security: download the browsers that the browser feature uses (docs/DESIGN.md §26.9).
//   npm run setup-browser                 headless Chromium for workers, and Chromium with a window
//                                         for the user's logins (security_request_user_login)
//   npm run setup-browser -- --headless-only  only the headless Chromium
//   npm run setup-browser -- --with-deps  Linux: also install the system libraries (needs sudo)
// Uses the playwright-core that @playwright/cli pins, so the browser build matches it.
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";

const require = createRequire(import.meta.url);
let core;
try {
	core = dirname(createRequire(require.resolve("@playwright/cli/package.json")).resolve("playwright-core/package.json"));
} catch {
	console.error("opencode-security: @playwright/cli is not installed; run npm install in the opencode-security package directory first.");
	process.exit(1);
}
const browsers = ["chromium-headless-shell", ...(process.argv.includes("--headless-only") ? [] : ["chromium"])];
const args = [join(core, "cli.js"), "install", ...(process.argv.includes("--with-deps") ? ["--with-deps"] : []), ...browsers];
console.log(`opencode-security: installing ${browsers.join(", ")} for playwright-core ${require(join(core, "package.json")).version}`);
const result = spawnSync(process.execPath, args, { stdio: "inherit" });
if (result.status !== 0) {
	if (process.platform === "linux" && !process.argv.includes("--with-deps"))
		console.error("opencode-security: on Linux the browser may also need system libraries: npm run setup-browser -- --with-deps (asks for sudo).");
	process.exit(result.status ?? 1);
}
