// Commands for TCP protocols other than HTTP inside the sandbox (docs/DESIGN.md §28.3).
//
// In the sandbox only connections through its proxy reach the network, and the proxy decides each
// one by the rules of engagement. HTTP clients use the proxy by themselves (HTTP_PROXY and the
// like). ssh, scp, and sftp connect directly, so the operating system refuses them before the
// rules are even checked. A directory put first in PATH holds:
//   ssh, scp, sftp   the real programs with a ProxyCommand through the proxy and multiplexing off
//                    (the user's ControlPath socket is not reachable in the sandbox)
//   pisec-connect    relays stdin and stdout to HOST:PORT through the proxy (HTTP CONNECT)
// The proxy judges the CONNECT like any other connection: refusals are recorded and reported.
import { execFileSync } from "node:child_process";
import { chmodSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const CONNECT_COMMAND = "pisec-connect";
export const SSH_COMMANDS = ["ssh", "scp", "sftp"] as const;

/** Relay script (node): CONNECT through the sandbox proxy named in the environment, then pipe. */
export const CONNECT_SCRIPT = String.raw`// opencode-security: ${CONNECT_COMMAND} [-w SECONDS] HOST PORT
import { writeSync } from "node:fs";
import { connect } from "node:net";
const usage = "usage: ${CONNECT_COMMAND} [-w SECONDS] HOST PORT (relays stdin and stdout to HOST:PORT through the sandbox proxy; -w ends after SECONDS without data; otherwise it ends when the server closes, or 5 seconds after stdin ended without data)";
const fail = (message) => {
	writeSync(2, "${CONNECT_COMMAND}: " + message + "\n");
	process.exit(1);
};
const args = process.argv.slice(2);
let idle = 0;
if (args[0] === "-w") {
	idle = Number(args[1]);
	if (!(idle > 0)) fail(usage);
	args.splice(0, 2);
}
if (args[0] === "-h" || args[0] === "--help") {
	writeSync(1, usage + "\n");
	process.exit(0);
}
const [host, port] = args;
if (!host || args.length !== 2 || !/^[0-9]+$/.test(port) || Number(port) < 1 || Number(port) > 65535) fail(usage);
if (!/^[A-Za-z0-9._:%-]+$/.test(host)) fail("bad host: " + host);
const raw = process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy;
if (!raw) fail("no sandbox proxy in the environment (HTTPS_PROXY); this command works inside the opencode-security sandbox");
const proxy = new URL(raw);
const target = (host.includes(":") ? "[" + host + "]" : host) + ":" + port;
const user = decodeURIComponent(proxy.username);
const auth = user ? "Proxy-Authorization: Basic " + Buffer.from(user + ":" + decodeURIComponent(proxy.password)).toString("base64") + "\r\n" : "";
const socket = connect({ host: proxy.hostname.replace(/^\[(.*)\]$/, "$1"), port: Number(proxy.port) || 80 });
socket.on("error", (error) => fail(target + ": " + error.message));
socket.write("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n" + auth + "\r\n");
let head = Buffer.alloc(0);
const onHead = (chunk) => {
	head = Buffer.concat([head, chunk]);
	const end = head.indexOf("\r\n\r\n");
	if (end < 0) {
		if (head.length > 65536) fail(target + ": the proxy sent no answer");
		return;
	}
	socket.off("data", onHead);
	const status = head.subarray(0, head.indexOf("\r\n")).toString("latin1").replace(/^HTTP\/[0-9.]+ /, "");
	if (!status.startsWith("200")) fail(target + ": " + status);
	const rest = head.subarray(end + 4);
	if (rest.length) process.stdout.write(rest);
	if (idle) socket.setTimeout(idle * 1000, () => socket.destroy());
	// Never end stdout or stdin: they may be sockets shared with the calling shell, and ending one
	// shuts it down for the shell too (its later output would be lost).
	socket.pipe(process.stdout, { end: false });
	// The end of stdin does not close the connection (servers may answer or greet later). It ends
	// when the server closes it, after -w SECONDS without data, or 5 seconds without data after stdin ended.
	process.stdin.pipe(socket, { end: false });
	process.stdin.on("end", () => {
		if (!idle) socket.setTimeout(5000, () => socket.destroy());
	});
	// Let the output drain (writes to a pipe are asynchronous on macOS): the process ends by itself.
	let received = rest.length > 0;
	socket.on("data", () => {
		received = true;
	});
	socket.on("close", () => {
		// In HTTP inspection mode the proxy accepts the tunnel first and closes it if refused; the
		// reason is in the [opencode-security policy] note of the command.
		if (!received) process.exitCode = 1;
		if (!received) writeSync(2, "${CONNECT_COMMAND}: " + target + ": closed without data (in HTTP inspection mode the sandbox proxy refuses protocols other than HTTP, HTTPS, and SSH; see the [opencode-security policy] note, if any)\n");
		process.stdin.unpipe(socket);
		process.stdin.pause();
		process.stdin.unref?.();
	});
};
socket.on("data", onHead);
`;

const quote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

function locate(command: string): string | undefined {
	try {
		const out = execFileSync("/bin/sh", ["-c", `command -v ${command}`], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
		return out.startsWith("/") ? out : undefined;
	} catch {
		return undefined;
	}
}

/**
 * Write the commands into `dir` (put first in the sandbox's PATH). `node` runs the relay. The real
 * ssh programs are found now, outside the sandbox, so the shims never find themselves.
 * Returns the commands written.
 */
export function writeNetTools(dir: string, node: string): string[] {
	const script = join(dir, "connect.mjs");
	writeFileSync(script, CONNECT_SCRIPT);
	// --no-warnings: NODE_USE_ENV_PROXY (set in the sandbox) makes node warn on stderr, which ssh shows.
	const relay = `${quote(node)} --no-warnings ${quote(script)}`;
	const tool = (name: string, body: string) => {
		const path = join(dir, name);
		writeFileSync(path, `#!/bin/sh\n# opencode-security sandbox (docs/DESIGN.md §28.3)\n${body}\n`);
		chmodSync(path, 0o755);
	};
	tool(CONNECT_COMMAND, `exec ${relay} "$@"`);
	const written = [CONNECT_COMMAND];
	// ssh runs ProxyCommand with the user's shell; the paths are quoted for any POSIX-like shell.
	const proxyCommand = `ProxyCommand=${relay} %h %p`;
	for (const name of SSH_COMMANDS) {
		const real = locate(name);
		if (!real) continue;
		tool(name, `exec ${quote(real)} -o ControlMaster=no -o ControlPath=none -o ${quote(proxyCommand)} "$@"`);
		written.push(name);
	}
	return written;
}

/** Shell line that puts the commands first in PATH. */
export function netToolsPrelude(dir: string): string {
	return `export PATH=${quote(dir)}:"$PATH"\n`;
}
