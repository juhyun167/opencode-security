// Starts the playwright-cli daemon for one opencode-security browser session (docs/DESIGN.md §26.3).
// Runs inside the sandbox: it turns the sandbox proxy that srt put in the environment into a
// Playwright configuration, then runs the daemon in the foreground so that the wrapping sandbox
// process owns its lifetime.
//   node launcher.cjs <runtime dir> <session> <daemon entry> <output dir>
// Options come in PISEC_BROWSER (JSON): { spki, mobile, device, idleTimeoutMs, navigationTimeoutMs, headed, channel, chromiumSandbox, proxy }.
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const [runtimeDir, session, daemon, outputDir] = process.argv.slice(2);
if (!runtimeDir || !session || !daemon || !outputDir) {
	console.error("usage: launcher.cjs <runtime dir> <session> <daemon entry> <output dir>");
	process.exit(2);
}
let options = {};
try {
	options = JSON.parse(process.env.PISEC_BROWSER || "{}");
} catch {
	// defaults
}
const proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy;
let proxy;
if (options.proxy) proxy = options.proxy;
else if (proxyUrl) {
	const u = new URL(proxyUrl);
	proxy = { server: `${u.protocol}//${u.hostname}:${u.port}`, ...(u.username ? { username: decodeURIComponent(u.username), password: decodeURIComponent(u.password) } : {}) };
}
const args = ["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"];
if (options.spki) args.push(`--ignore-certificate-errors-spki-list=${options.spki}`);
const config = {
	browser: {
		browserName: "chromium",
		launchOptions: {
			...(options.channel ? { channel: options.channel } : {}),
			headless: !options.headed,
			// Chromium's own sandbox cannot start inside the OS sandbox; the OS sandbox confines the browser instead.
			// The login browser (headed, outside the OS sandbox) keeps it unless the caller says it cannot start.
			chromiumSandbox: !!options.headed && options.chromiumSandbox !== false,
			...(proxy ? { proxy } : {}),
			args,
		},
		contextOptions: {},
	},
	outputDir,
	outputMode: "file",
	allowUnrestrictedFileAccess: true,
	timeouts: { navigation: options.navigationTimeoutMs || 45000 },
};
const configFile = path.join(runtimeDir, "config.json");
fs.writeFileSync(configFile, JSON.stringify(config), { mode: 0o600 });
const daemonArgs = ["--no-warnings", daemon, session, `--config=${configFile}`];
if (options.headed) daemonArgs.push("--headed");
if (options.mobile) daemonArgs.push("--mobile");
if (options.device) daemonArgs.push(`--device=${options.device}`);
if (options.idleTimeoutMs) daemonArgs.push(`--idle-timeout=${options.idleTimeoutMs}`);
const child = spawn(process.execPath, daemonArgs, { stdio: "inherit", cwd: outputDir });
child.on("exit", (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
for (const sig of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(sig, () => child.kill(sig));
