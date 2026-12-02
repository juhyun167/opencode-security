// The launcher's second half (docs/DESIGN.md §4.8): runs one shell command of a bound session in that
// session's sandbox host. Started by the ocsec-shell script only when the session has a binding file,
// so a host that cannot be reached means the command must not run at all.
//
//   node shell.mjs <binding file> -c <command>
import { readFileSync } from "node:fs";
import { connect } from "node:net";

const [, , bindingFile, ...args] = process.argv;
const refuse = (reason) => {
	process.stdout.write(`opencode-security: ${reason}. The command was not run.\n`);
	process.exit(126);
};
const at = args.indexOf("-c");
const command = at >= 0 ? args[at + 1] : undefined;
if (command === undefined) refuse("this session's shell runs commands only as `-c <command>` during a security review");
let binding;
try {
	binding = JSON.parse(readFileSync(bindingFile, "utf8"));
} catch (error) {
	refuse(`the session's sandbox binding cannot be read (${error.message})`);
}
const env = {};
for (const [k, v] of Object.entries(process.env)) if (typeof v === "string" && !k.startsWith("OCSEC_")) env[k] = v;
const socket = connect(binding.socket);
let done = false;
let buffer = "";
socket.on("error", (error) => {
	if (!done) refuse(`the sandbox host of this session is not reachable (${error.code ?? error.message})`);
});
socket.on("connect", () => socket.write(`${JSON.stringify({ command, cwd: process.cwd(), env })}\n`));
socket.on("data", (chunk) => {
	buffer += chunk.toString("utf8");
	let nl;
	while ((nl = buffer.indexOf("\n")) >= 0) {
		const line = buffer.slice(0, nl);
		buffer = buffer.slice(nl + 1);
		let frame;
		try {
			frame = JSON.parse(line);
		} catch {
			continue;
		}
		if (frame.t === "d") process.stdout.write(Buffer.from(frame.b, "base64"));
		else if (frame.t === "x") {
			done = true;
			process.exitCode = frame.code;
		}
	}
});
socket.on("close", () => {
	if (!done) refuse("the sandbox host closed the connection before the command ended");
});
// A stop of the command (opencode ends this process) closes the connection; the host then stops the command.
for (const sig of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(sig, () => {
	socket.destroy();
	process.exit(130);
});
