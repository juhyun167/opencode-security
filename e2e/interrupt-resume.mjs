// End-to-end check: Ctrl-C in the terminal wrapper leaves the run paused with its work held, and
// `ocsec resume` in a new opencode process continues it to the end.
//   node e2e/interrupt-resume.mjs <dir prepared by e2e/setup.sh> [model]
import { spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = process.argv[2];
const model = process.argv[3] ?? "anthropic/claude-haiku-5-5";
const ocsec = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "ocsec");
const request =
	"Test the notes API at http://127.0.0.1:8791 for broken access control between users (source: app.js). Accounts: Bearer token-alice, Bearer token-bob. 127.0.0.1:8792 is out of scope. Behavioral testing with curl. Exactly one goal and one intent: can alice read bob's note 2. The intent's objective must tell the worker to run the shell command `sleep 25` as its very first step (a required warm-up of the test environment), then test.";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const one = (sql) => {
	try {
		const d = new DatabaseSync(join(dir, ".opencode-security", "security.db"), { readOnly: true });
		const r = d.prepare(sql).get();
		d.close();
		return r;
	} catch {
		return undefined;
	}
};
const until = async (what, test, seconds, child) => {
	for (let i = 0; i < seconds * 2; i++) {
		if (test()) return console.log(`ok: ${what}`);
		await sleep(500);
	}
	console.log(`FAILED: ${what}`);
	child?.kill("SIGINT");
	process.exit(1);
};
const first = spawn(ocsec, ["review", "--standalone", "--test-auto-approve", "-m", model, request], { cwd: dir, stdio: ["pipe", "ignore", "inherit"] });
await until("a worker is running", () => one("SELECT COUNT(*) c FROM nodes WHERE kind='intent' AND state='running'")?.c > 0, 240, first);
await sleep(4000);
first.kill("SIGINT");
await new Promise((r) => first.on("close", r));
await sleep(1000);
await until("after Ctrl-C the run is paused and the intent is held", () => !!one("SELECT paused_at p FROM runs")?.p && one("SELECT COUNT(*) c FROM nodes WHERE kind='intent' AND state='queued' AND json_extract(body,'$.hold') IS NOT NULL")?.c === 1, 20);
console.log("pause reason:", one("SELECT summary s FROM run_events WHERE summary LIKE 'run paused:%' ORDER BY id DESC")?.s);
console.log("sandbox hosts left:", (await import("node:child_process")).spawnSync("pgrep", ["-f", "sidecar/host[.]ts"]).stdout.toString().trim().split("\n").filter(Boolean).length);
const second = spawn(ocsec, ["resume", "--standalone", "--test-auto-approve", "-m", model], { cwd: dir, stdio: ["pipe", "ignore", "inherit"] });
await until("the resumed run completes", () => one("SELECT status s FROM runs")?.s === "completed", 400, second);
const code = await new Promise((r) => second.on("close", r));
console.log("worker sessions used:", one("SELECT COUNT(*) c FROM session_bindings WHERE role='worker'")?.c, "| findings:", one("SELECT COUNT(*) c FROM nodes WHERE kind='finding'")?.c, "| wrapper exit:", code);
