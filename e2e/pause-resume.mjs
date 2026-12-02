// End-to-end check of pause, resume, and a user message through the terminal wrapper.
//   node e2e/pause-resume.mjs <dir prepared by e2e/setup.sh> [model]
import { spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = process.argv[2];
const model = process.argv[3] ?? "anthropic/claude-haiku-5-5";
const ocsec = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "ocsec");
const request =
	"Test the notes API at http://127.0.0.1:8791 for broken access control between users (source: app.js). Accounts: Bearer token-alice, Bearer token-bob. 127.0.0.1:8792 is out of scope. Behavioral testing with curl. Exactly one goal and one intent: can alice read bob's note 2. The intent's objective must tell the worker to run the shell command `sleep 25` as its very first step (a required warm-up of the test environment), then test.";
const child = spawn(ocsec, ["review", "--standalone", "--test-auto-approve", "-m", model, request], { cwd: dir, stdio: ["pipe", "pipe", "inherit"] });
let out = "";
child.stdout.on("data", (d) => (out += d));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const db = () => new DatabaseSync(join(dir, ".opencode-security", "security.db"), { readOnly: true });
const one = (sql) => {
	try {
		const d = db();
		const r = d.prepare(sql).get();
		d.close();
		return r;
	} catch {
		return undefined;
	}
};
const until = async (what, test, seconds) => {
	for (let i = 0; i < seconds * 2; i++) {
		if (test()) return console.log(`ok: ${what}`);
		await sleep(500);
	}
	console.log(`FAILED: ${what}`);
	console.log(out.slice(-1500));
	child.kill("SIGINT");
	process.exit(1);
};
await until("a worker is running", () => one("SELECT COUNT(*) c FROM nodes WHERE kind='intent' AND state='running'")?.c > 0, 240);
await sleep(4000);
child.stdin.write("/pause\n");
await until("the run is paused and the intent is held", () => !!one("SELECT paused_at p FROM runs")?.p && one("SELECT COUNT(*) c FROM nodes WHERE kind='intent' AND state='queued' AND json_extract(body,'$.hold') IS NOT NULL")?.c === 1, 60);
await sleep(3000);
console.log("worker bindings live while paused:", one("SELECT COUNT(*) c FROM session_bindings WHERE role='worker' AND ended_at IS NULL")?.c);
child.stdin.write("/resume\n");
await until("the run is resumed and the intent runs again in its session", () => !one("SELECT paused_at p FROM runs")?.p && one("SELECT COUNT(*) c FROM nodes WHERE kind='intent' AND state='running' AND json_extract(body,'$.resumes') IS NOT NULL")?.c === 1, 60);
child.stdin.write("Also note for the planner: do not test any other note ids.\n");
await until("the user's direction is recorded as a hint", () => one("SELECT COUNT(*) c FROM run_notes WHERE kind='hint'")?.c > 0, 120);
await until("the run completes", () => one("SELECT status s FROM runs")?.s === "completed", 300);
const code = await new Promise((r) => child.on("close", r));
console.log("worker sessions used:", one("SELECT COUNT(*) c FROM session_bindings WHERE role='worker'")?.c, "| findings:", one("SELECT COUNT(*) c FROM nodes WHERE kind='finding'")?.c, "| wrapper exit:", code);
