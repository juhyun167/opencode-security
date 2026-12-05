// ocsec: the terminal wrapper (docs/DESIGN.md §4.7). It runs opencode only as `opencode run`, shows
// the front agent's replies, and is where the user answers what only a person may decide: the scope
// confirmation and the network policy. It talks to the plugin through the review database alone.
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { createInterface } from "node:readline";
import { type Db, DbHandle, openDb } from "../core/db.ts";
import { accessLinks, LINK_NOTE, linksFromElsewhere, linksText, webRecordPath } from "../web/instance.ts";
import { answerRequest, frontSession, getRequest, heartbeat, openRound, pendingRequests, postInbox, requestsToShow, removeClient, type UserRequest } from "../core/ext.ts";
import { footerText } from "../core/footer.ts";
import { dataDir, dbPathOf } from "../core/paths.ts";
import { getLiveRun, latestEndedRun, listRuns } from "../core/store.ts";

const USAGE = `Usage:
  ocsec review [--no-sandbox] [--auto] [--standalone] [-m provider/model] <request>   start a security review in this directory
                                                             (--auto: auto mode, requests you do not answer are answered for you)
  ocsec resume [message]                                     continue the paused or interrupted run
  ocsec continue <message>                                   reopen the run that ended last
  ocsec pause | stop                                         pause or stop the live run (stop asks whether to keep or delete it)
  ocsec auto on | off                                        switch auto mode for the live run
  ocsec delete <run>                                         delete an ended run, after a confirmation
  ocsec report                                               write ./security-review.md from all completed runs
  ocsec web                                                  show the address of the read-only web UI (serving it if nothing does)
  ocsec status | runs                                        show the run's state, or the runs of this directory

While a review runs, type a message for the review's agent, or /pause, /resume [message], /stop, /auto on|off, /status, /web.`;

const dim = (s: string) => (process.stdout.isTTY ? `\x1b[2m${s}\x1b[0m` : s);
const bold = (s: string) => (process.stdout.isTTY ? `\x1b[1m${s}\x1b[0m` : s);
const say = (s = "") => process.stdout.write(`${s}\n`);

function database(cwd: string): Db {
	mkdirSync(dataDir(cwd), { recursive: true });
	return openDb(dbPathOf(cwd));
}

function statusLine(db: Db): string {
	const run = getLiveRun(db) ?? latestEndedRun(db);
	if (!run) return "no security review run in this directory";
	return footerText(db, run.id, { phase: pendingRequests(db, run.id).length ? "awaiting_user" : openRound(db, run.id) ? "planner" : "idle", maxWorkers: 8, shortcut: "", continueHint: !getLiveRun(db) }).replace(/ ·  panel$/, "");
}

interface Options {
	model?: string;
	/** Run opencode with a private server (opencode run --standalone) instead of the background service. */
	standalone: boolean;
	/** Tests only: answer every request with its first option, so a review can run without a person. */
	autoApprove: boolean;
}

/** Run one `opencode run` turn of the front session and serve the user until it ends. */
async function attach(cwd: string, message: string, opts: Options, session?: string): Promise<number> {
	// The connection follows the file: if the user removes .opencode-security/ while this runs, the
	// wrapper says so and goes on with the new database instead of answering into the removed one.
	const records = new DbHandle(dbPathOf(cwd), {
		prepare: () => mkdirSync(dataDir(cwd), { recursive: true }),
		onReplaced: () => say(dim("\nThe review records were removed (.opencode-security/ was deleted); the run ended with them.")),
	});
	const db = (): Db => records.get()!;
	const clientId = randomUUID();
	const beat = () => {
		try {
			heartbeat(db(), clientId, "wrapper", process.pid);
		} catch {
			// the next beat tries again
		}
	};
	beat();
	const beating = setInterval(beat, 1500);

	const args = ["run", ...(opts.standalone ? ["--standalone"] : []), "--agent", "security-review", "--format", "json", ...(opts.model ? ["-m", opts.model] : []), ...(session ? ["--session", session] : ["--title", "security review"]), message];
	const child = spawn("opencode", args, { cwd, stdio: ["ignore", "pipe", "inherit"] });

	// ── what the front agent says ────────────────────────────────
	let buffer = "";
	child.stdout.on("data", (chunk: Buffer) => {
		buffer += chunk.toString("utf8");
		let nl: number;
		while ((nl = buffer.indexOf("\n")) >= 0) {
			const line = buffer.slice(0, nl);
			buffer = buffer.slice(nl + 1);
			if (!line.trim()) continue;
			let e: any;
			try {
				e = JSON.parse(line);
			} catch {
				say(line);
				continue;
			}
			if (e.type === "text" && e.part?.text?.trim()) say(`\n${e.part.text.trim()}\n`);
			else if (e.type === "tool_use") say(dim(`  · ${e.part?.tool}${e.part?.state?.status === "error" ? ` failed: ${String(e.part.state.error).split("\n")[0]}` : ""}`));
			else if (e.type === "error") say(`error: ${e.error?.message ?? JSON.stringify(e.error)}`);
		}
	});

	// ── the user's side ──────────────────────────────────────────
	const rl = createInterface({ input: process.stdin });
	let waiting: ((line: string | undefined) => void) | undefined;
	let closed = false;
	const typed: string[] = [];
	const onLine = (line: string) => {
		if (waiting) {
			const w = waiting;
			waiting = undefined;
			return w(line);
		}
		typed.push(line);
	};
	rl.on("line", onLine);
	rl.on("close", () => {
		closed = true;
		waiting?.(undefined);
	});
	/**
	 * One line for a request. Resolves null when the request was settled elsewhere in the meantime (the
	 * terminal UI, the form, or auto mode, docs/DESIGN.md §36), undefined when the input ended.
	 */
	const readLine = (prompt: string, req: UserRequest): Promise<string | undefined | null> => {
		process.stdout.write(prompt);
		if (typed.length) return Promise.resolve(typed.shift());
		if (closed) return Promise.resolve(undefined);
		return new Promise((resolve) => {
			let done = false;
			const finish = (value: string | undefined | null) => {
				if (done) return;
				done = true;
				clearInterval(timer);
				if (waiting === take) waiting = undefined;
				resolve(value);
			};
			const take = (line: string | undefined) => finish(line);
			waiting = take;
			const timer = setInterval(() => {
				try {
					if (getRequest(db(), req.id)?.state !== "pending") finish(null);
				} catch {
					// the next check tries again
				}
			}, 300);
		});
	};
	/** Say how a request was settled without this terminal. */
	const settledElsewhere = (req: UserRequest) => {
		const r = getRequest(db(), req.id);
		const a = (r?.answer ?? {}) as Record<string, unknown>;
		const what = a.approved !== undefined ? (a.approved ? "approved" : "rejected") : a.choice !== undefined ? String(a.choice) : Array.isArray(a.answers) ? (a.answers as string[][]).map((x) => x.join(", ")).join(" / ") : (r?.state ?? "settled");
		say(dim(`\n${r?.via === "auto" ? "Answered by auto mode (you did not answer in time)" : "Answered elsewhere"}: ${what}${r?.via === "auto" && a.reason ? `. ${String(a.reason).slice(0, 400)}` : ""}`));
	};

	const answer = async (req: UserRequest): Promise<void> => {
		say(`\n${bold(`── ${req.title} (request #${req.id}) ──`)}`);
		if (req.kind === "questions") {
			const questions = (req.payload.questions ?? []) as Array<{ question: string; header: string; options: Array<{ label: string; description?: string }>; multiple?: boolean }>;
			const answers: string[][] = [];
			for (const q of questions) {
				say(`\n${q.question}\n`);
				q.options.forEach((o, i) => say(`  ${i + 1}. ${o.label}${o.description ? dim(`  ${o.description}`) : ""}`));
				const line = opts.autoApprove ? "1" : await readLine(`\nChoose a number${q.multiple ? "(s, comma-separated)" : ""}, or type your answer: `, req);
				if (line === null) return settledElsewhere(req);
				if (line === undefined) return;
				const picks = line.split(",").map((s) => s.trim()).filter(Boolean);
				const labels = picks.every((p) => /^\d+$/.test(p) && q.options[Number(p) - 1]) ? picks.map((p) => q.options[Number(p) - 1]!.label) : [line.trim()];
				answers.push(labels.filter(Boolean));
			}
			if (!answerRequest(db(), req.id, { answers }, "cli")) settledElsewhere(req);
			return;
		}
		say(`\n${req.body}\n`);
		if (req.kind === "policy") {
			const line = opts.autoApprove ? "y" : await readLine("Approve? [y = approve, n = reject, or type what should change]: ", req);
			if (line === null) return settledElsewhere(req);
			if (line === undefined) return;
			const t = line.trim();
			if (/^(y|yes|approve)$/i.test(t)) answerRequest(db(), req.id, { approved: true }, "cli");
			else answerRequest(db(), req.id, { approved: false, ...(t && !/^(n|no|reject)$/i.test(t) ? { feedback: t } : {}) }, "cli");
			say(dim(/^(y|yes|approve)$/i.test(t) ? "approved" : "rejected"));
			return;
		}
		const options = (req.payload.options ?? []) as string[];
		options.forEach((o, i) => say(`  ${i + 1}. ${o}`));
		const line = opts.autoApprove ? "1" : await readLine("\nChoose a number, or type your answer: ", req);
		if (line === null) return settledElsewhere(req);
		if (line === undefined) return;
		const n = Number(line.trim());
		answerRequest(db(), req.id, { choice: Number.isInteger(n) && options[n - 1] ? options[n - 1] : line.trim() }, "cli");
	};

	const handleTyped = (line: string) => {
		const t = line.trim();
		if (!t) return;
		if (t === "/status") return say(dim(statusLine(db())));
		if (t === "/web") return void webLink(true);
		const m = /^\/(pause|resume|stop|continue|delete|auto)(\s.*)?$/.exec(t);
		if (m) postInbox(db(), "command", `${m[1]}${m[2] ?? ""}`.trim());
		else postInbox(db(), "message", t);
	};

	// The web UI that opencode serves while the run is open: its address is shown once, and again on /web.
	let webShown = false;
	let webTried = 0;
	const webLink = async (asked: boolean): Promise<void> => {
		if (!asked && Date.now() - webTried < 3000) return;
		webTried = Date.now();
		const got = await linksFromElsewhere(cwd).catch(() => undefined);
		if (!got) {
			if (asked) say(dim("The web UI is not running yet."));
			return;
		}
		webShown = true;
		say(`\n${bold("Web UI")} (read-only, while this run is open; type /web to see the address again)\n${linksText(got.links)}\n${dim(LINK_NOTE)}\n`);
	};

	let lastStatus = "";
	let busy = false;
	const loop = setInterval(async () => {
		if (busy) return;
		busy = true;
		try {
			const run = getLiveRun(db());
			const pending = requestsToShow(db(), run?.id);
			if (pending.length) await answer(pending[0]!);
			else while (typed.length && !waiting) handleTyped(typed.shift()!);
			if (!webShown && run && existsSync(webRecordPath(cwd))) await webLink(false);
			const status = statusLine(db());
			if (status !== lastStatus) {
				lastStatus = status;
				say(dim(status));
			}
		} catch (error) {
			say(`ocsec: ${(error as Error).message}`);
		} finally {
			busy = false;
		}
	}, 300);

	const stop = () => child.kill("SIGINT");
	process.on("SIGINT", stop);
	process.on("SIGTERM", stop);
	const code = await new Promise<number>((resolve) => child.on("close", (c) => resolve(c ?? 1)));
	clearInterval(loop);
	clearInterval(beating);
	rl.close();
	try {
		removeClient(db(), clientId);
		say(dim(statusLine(db())));
		records.close();
	} catch {
		// ignore
	}
	return code;
}

async function main(): Promise<number> {
	const argv = process.argv.slice(2);
	const cwd = process.cwd();
	const opts: Options = { autoApprove: false, standalone: false };
	let noSandbox = false;
	let auto = false;
	const rest: string[] = [];
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i]!;
		if (a === "-m" || a === "--model") opts.model = argv[++i];
		else if (a === "--no-sandbox") noSandbox = true;
		else if (a === "--auto") auto = true;
		else if (a === "--standalone") opts.standalone = true;
		else if (a === "--test-auto-approve") opts.autoApprove = true;
		else rest.push(a);
	}
	const [command, ...words] = rest;
	const text = words.join(" ").trim();
	const existing = () => (existsSync(dbPathOf(cwd)) ? database(cwd) : undefined);
	const front = () => {
		const db = existing();
		const run = db ? (getLiveRun(db) ?? latestEndedRun(db)) : undefined;
		const session = db && run ? frontSession(db, run.id) : undefined;
		db?.close();
		return session;
	};
	switch (command) {
		case "review":
			if (!text) break;
			return attach(cwd, `/security-review ${noSandbox ? "--no-sandbox " : ""}${auto ? "--auto " : ""}${text}`, opts);
		case "resume":
			return attach(cwd, `/security-review resume ${text}`.trim(), opts, front());
		case "continue":
			if (!text) break;
			return attach(cwd, `/security-review continue ${text}`, opts, front());
		case "report":
			return attach(cwd, "/security-review report", opts, front());
		case "delete": {
			// Deleting is confirmed here in the terminal; opencode removes the run's sessions with its records.
			const id = /^#?(\d+)$/.exec(text)?.[1];
			if (!id) return say("Usage: ocsec delete <run number>   (ocsec runs lists them)"), 1;
			return attach(cwd, `/security-review delete ${id}`, opts, front());
		}
		case "web": {
			// The read-only web UI of this directory's records, served by this process until it is stopped.
			const { startWeb, stopWeb } = await import("../web/host.ts");
			const result = await startWeb({ cwd, dbPath: dbPathOf(cwd) });
			if (result.kind === "failed") return say(`The web UI could not start: ${result.reason}`), 1;
			if (result.kind === "elsewhere") {
				// opencode serves it (a run is open there).
				return say(`opencode-security web UI (served by pid ${result.pid}):\n${linksText(accessLinks(result.port))}\n${LINK_NOTE}`), 0;
			}
			say(`opencode-security web UI:\n${linksText(result.server.accessLinks())}\n${LINK_NOTE}\nCtrl-C stops it.`);
			const rl = createInterface({ input: process.stdin });
			rl.on("line", () => say(linksText(result.server.accessLinks())));
			const alive = setInterval(() => {}, 60_000); // the server's sockets do not keep the process alive
			await new Promise<void>((resolve) => {
				process.on("SIGINT", resolve);
				process.on("SIGTERM", resolve);
				if (words.includes("--once")) setTimeout(resolve, 3000);
			});
			clearInterval(alive);
			rl.close();
			await stopWeb(cwd, "stopped by the user");
			return 0;
		}
		case "pause":
		case "stop": {
			const db = existing();
			if (!db || !getLiveRun(db)) return say("There is no live run in this directory."), 1;
			// A wrapper or the opencode terminal UI holds the run: its plugin reads the mailbox.
			postInbox(db, "command", command);
			say(`Sent "${command}" to the run. If no opencode process serves this directory, use: ocsec resume, then /${command}.`);
			db.close();
			return 0;
		}
		case "auto": {
			if (text !== "on" && text !== "off") return say("Usage: ocsec auto on | off   (ocsec review --auto <request> starts a run in auto mode)"), 1;
			const db = existing();
			if (!db || !getLiveRun(db)) return say("There is no live run in this directory. ocsec review --auto <request> starts one in auto mode."), 1;
			postInbox(db, "command", `auto ${text}`);
			say(`Sent "auto ${text}" to the run. If no opencode process serves this directory, use: ocsec resume, then /auto ${text}.`);
			db.close();
			return 0;
		}
		case "status": {
			const db = existing();
			say(db ? statusLine(db) : "no security review run in this directory");
			db?.close();
			return 0;
		}
		case "runs": {
			const db = existing();
			for (const r of db ? listRuns(db, { limit: 50 }) : []) say(`#${r.id}  ${r.status.padEnd(15)} goals ${r.goals.met}/${r.goals.total}  findings ${Object.values(r.findings).reduce((a, b) => a + b, 0)}  ${r.request.replace(/\s+/g, " ").slice(0, 70)}`);
			db?.close();
			return 0;
		}
	}
	say(USAGE);
	return command ? 1 : 0;
}

main().then(
	(code) => process.exit(code),
	(error) => {
		process.stderr.write(`ocsec: ${error instanceof Error ? error.message : String(error)}\n`);
		process.exit(1);
	},
);
