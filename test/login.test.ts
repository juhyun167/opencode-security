// The user's login window (docs/DESIGN.md §26.7) without a browser: the request and its checks, the
// questions while the window is open, the planner's notice, the run state, the schema migration, and
// the protocol between the plugin and the sandbox host. test/browser-login.test.ts opens a real window.
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { join } from "node:path";
import { test } from "node:test";
import type { LoginResult } from "../src/browser/login.ts";
import { DEFAULT_CONFIG } from "../src/config.ts";
import { openDb } from "../src/core/db.ts";
import { answerRequest, createRequest, getBinding, getRequest, pendingRequests, type UserRequest } from "../src/core/ext.ts";
import { renderOverviewText, runOverview } from "../src/core/overview.ts";
import { createRun, defineRun, getRun } from "../src/core/store.ts";
import { Engine, type EngineHost } from "../src/engine/engine.ts";
import {
	CHECK_RETRY,
	CHECK_SAVE,
	checkAnswer,
	draftLoginRequest,
	LOGIN_CANCEL,
	LOGIN_DECLINE,
	LOGIN_DONE,
	LOGIN_REPORT,
	loginConsent,
	loginNotice,
	recordLogin,
	waitAnswer,
} from "../src/engine/login.ts";
import { loginRequest } from "../src/sidecar/client.ts";
import { callTool, SECURITY_TOOLS, type CallContext } from "../src/tools/registry.ts";
import { approvePolicy, confirm, tempDb, tempDir } from "./helpers.ts";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const BROWSER = [{ effect: "allow" as const, action: "net.connect" as const, host: "localhost", ports: "8080" }, { effect: "allow" as const, action: "browser.use" as const }];
const env = (dir: string, runId: number) => ({ cwd: dir, runDir: join(dir, "runs", String(runId)), channel: "chromium" as const, timeoutMinutes: 15, available: true });

const saved = (over: Partial<LoginResult> = {}): LoginResult => ({ saved: true, file: "/tmp/x/logins/alice.json", cookies: [{ domain: "localhost", count: 2 }], origins: 1, refused: [], observed: [], placement: "outside", ...over });

test("a login request needs the browser rule, a valid name and url, and one request per account", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		approvePolicy(t.db, run.id);
		assert.throws(() => draftLoginRequest(t.db, run, { name: "alice", url: "http://localhost:8080/login", reason: "the admin account" }, "planner", env(t.dir, run.id)), /does not allow the browser/);
		approvePolicy(t.db, run.id, BROWSER);
		assert.throws(() => draftLoginRequest(t.db, run, { name: "a b", url: "http://localhost:8080/login", reason: "admin" }, "planner", env(t.dir, run.id)), /name must be/);
		assert.throws(() => draftLoginRequest(t.db, run, { name: "alice", url: "localhost:8080", reason: "admin" }, "planner", env(t.dir, run.id)), /url must start/);
		assert.throws(() => draftLoginRequest(t.db, run, { name: "alice", url: "http://localhost:8080/", check_url: "/inbox", reason: "admin" }, "planner", env(t.dir, run.id)), /check_url must start/);
		const req = draftLoginRequest(t.db, run, { name: "alice", url: "http://localhost:8080/login", check_url: "http://localhost:8080/inbox", reason: "the admin account" }, "planner", env(t.dir, run.id));
		assert.equal(req.kind, "login");
		assert.equal(req.asked_by, "planner");
		assert.deepEqual(req.payload.params, { name: "alice", url: "http://localhost:8080/login", reason: "the admin account", check_url: "http://localhost:8080/inbox" });
		assert.ok((req.payload.options as string[]).includes(LOGIN_DECLINE));
		assert.match(String(req.payload.question), /Purpose: the admin account[\s\S]*Open the login window\?/);
		assert.equal(String(req.payload.state_file), join("runs", String(run.id), "logins", "alice.json"));
		assert.throws(() => draftLoginRequest(t.db, run, { name: "alice", url: "http://localhost:8080/login", reason: "again" }, "planner", env(t.dir, run.id)), /already waits/);
		// Every option that opens the window opens it; anything else does not.
		for (const o of req.payload.options as string[]) assert.equal(loginConsent(o).open, o !== LOGIN_DECLINE);
		assert.deepEqual(loginConsent("not now, I am busy"), { open: false, observe: false });
	} finally {
		t.cleanup();
	}
});

test("the answers while the window is open: Done, Cancel, a problem the user types, and the failed check", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		const ask = (choice?: string): UserRequest => {
			const r = createRequest(t.db, { runId: run.id, kind: "decision", askedBy: "system", title: "t", body: "b" });
			if (choice !== undefined) answerRequest(t.db, r.id, { choice }, "cli");
			return getRequest(t.db, r.id)!;
		};
		assert.equal(waitAnswer(ask(LOGIN_DONE)), true);
		assert.equal(waitAnswer(ask(LOGIN_CANCEL)), false);
		assert.equal(waitAnswer(ask()), false, "unanswered closes the window");
		assert.deepEqual(waitAnswer(ask("the site answered 429")), { message: "the site answered 429" });
		assert.deepEqual(waitAnswer(ask(LOGIN_REPORT)), { message: "the user reported a problem without saying what it was" });
		assert.equal(checkAnswer(ask(CHECK_RETRY)), "retry");
		assert.equal(checkAnswer(ask(CHECK_SAVE)), "save");
		assert.equal(checkAnswer(ask("whatever")), "cancel");
		assert.equal(checkAnswer(ask()), "cancel");
	} finally {
		t.cleanup();
	}
});

test("what the window ended with is recorded: the run state lists the saved logins and the attempts, and the planner is told", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "front" });
		approvePolicy(t.db, run.id, BROWSER);
		const params = { name: "alice", url: "http://localhost:8080/login", reason: "admin", check_url: "http://localhost:8080/inbox" };
		const failed = recordLogin(t.db, run.id, params, { ...saved({ saved: false, file: undefined, cookies: [], origins: 0 }), note: "the user cancelled the login" }, { cwd: "/tmp/x", observe: false, canObserve: false, disabled: false });
		assert.equal(failed.saved, false);
		const ok = recordLogin(t.db, run.id, params, saved({ check: { url: params.check_url, final_url: params.check_url, title: "inbox", passed: true }, observed: [{ host: "idp.example", port: 443, count: 3 }] }), { cwd: "/tmp/x", observe: true, canObserve: true, disabled: false });
		assert.equal(ok.logged_in, true);
		assert.equal(ok.state_file, join("logins", "alice.json"));
		assert.deepEqual(ok.observed_hosts, [{ host: "idp.example", port: 443, count: 3 }]);
		assert.match(String(ok.next), /ONE security_request_policy_approval call/);
		const roe = runOverview(t.db, run.id).rules_of_engagement as { user_logins: Array<{ saved_at: string }> };
		assert.deepEqual(roe.user_logins, [{ name: "alice", saved_at: roe.user_logins[0]!.saved_at, logged_in: true }]);
		const text = renderOverviewText(t.db, run.id);
		assert.match(text, /user logins saved: alice \(saved .*, logged-in check passed\)/);
		assert.match(text, /login attempts, latest last .*"alice": not saved \(the user cancelled the login\); .*"alice": saved, logged-in check passed/);
		assert.match(loginNotice(4, params, ok), /The user logged in for your request #4: login "alice" is saved .*The logged-in check passed.*idp\.example:443/);
		assert.match(loginNotice(4, params, failed), /Your login request #4 \("alice"\) ended without a saved login: the user cancelled the login\./);
		assert.match(loginNotice(4, params, ok, true), /the login request #4 they made through their own session/);
	} finally {
		t.cleanup();
	}
});

function setup(userLogin: EngineHost["userLogin"]) {
	const t = tempDb();
	const sessions: Array<{ id: string; role: string; prompts: string[] }> = [];
	const front: string[] = [];
	const host: EngineHost = {
		createSession: async (input) => {
			const id = `ses_${sessions.length + 1}`;
			sessions.push({ id, role: input.role, prompts: [] });
			return id;
		},
		prompt: async (id, text) => {
			sessions.find((s) => s.id === id)!.prompts.push(text);
		},
		interrupt: async () => {},
		notifyFront: async (_id, text) => {
			front.push(text);
		},
		frontModel: async () => ({ providerID: "anthropic", id: "claude-haiku-5-5" }),
		startSidecar: async () => undefined,
		stopSidecar: () => {},
		...(userLogin ? { userLogin } : {}),
	};
	const config = { ...DEFAULT_CONFIG, wakeDebounceMs: 0, maxWorkers: 2 };
	const engine = new Engine({ cwd: t.dir, db: () => t.db, host, config: () => config, failedRoundRetryMs: 20 });
	const login: CallContext["login"] = { env: (run) => env(t.dir, run.id), run: async () => ({ saved: false }) };
	const call = (sessionId: string, name: string, args: unknown, ask?: CallContext["ask"]) => {
		const binding = getBinding(t.db, sessionId)!;
		const tool = SECURITY_TOOLS.find((x) => x.name === name)!;
		return callTool(tool, { db: t.db, role: binding.role === "worker" ? "worker" : "planner", cwd: t.dir, dataDir: join(t.dir, "opencode-security"), binding, engine, ask: ask ?? (async (r) => r), login }, args);
	};
	return { t, engine, sessions, front, call };
}

async function active(s: ReturnType<typeof setup>) {
	const { run } = await s.engine.startRun({ request: "Review the admin API", frontSessionId: "front", sandbox: { enforced: true } });
	confirm(s.t.db, run.id);
	approvePolicy(s.t.db, run.id, BROWSER);
	defineRun(s.t.db, run.id, { scope: { targets: [{ kind: "repository", locator: s.t.dir }], modes: ["source_review"] }, goals: [{ text: "Authorization", success_criteria: "each endpoint reviewed" }] });
	s.engine.onDefined();
	await sleep(30);
	return run;
}

test("the planner's login request: the front session is told, the window opens when the user agrees, and a later round is told what was saved", async () => {
	const opened: UserRequest[] = [];
	const s = setup(async (req) => {
		opened.push(req);
		return { saved: true, logged_in: true, state_file: "runs/1/logins/alice.json", check: { url: "http://localhost:8080/inbox", final_url: "http://localhost:8080/inbox", title: "inbox", passed: true } };
	});
	try {
		const run = await active(s);
		const round1 = s.sessions[0]!;
		const r = JSON.parse(await s.call(round1.id, "request_user_login", { name: "alice", url: "http://localhost:8080/login", reason: "the admin account", check_url: "http://localhost:8080/inbox" }));
		assert.equal(r.pending, true);
		assert.match(s.front.at(-1)!, new RegExp(`The planner needs the user: request #${r.request_id} \\(login\\).*security_present_request`));
		const req = getRequest(s.t.db, r.request_id)!;
		await s.engine.onSessionEnd(round1.id);
		answerRequest(s.t.db, req.id, { choice: (req.payload.options as string[])[0] }, "cli");
		s.engine.applyAnswers();
		s.engine.applyAnswers();
		await sleep(60);
		assert.equal(opened.length, 1, "the window opens once");
		const round2 = s.sessions.filter((x) => x.role === "planner")[1]!;
		assert.match(round2.prompts[0]!, /The user logged in for your request #\d+: login "alice" is saved .*The logged-in check passed/);

		// Declined: nothing opens, the attempt is recorded, and the planner is told not to ask again at once.
		const r2 = JSON.parse(await s.call(round2.id, "request_user_login", { name: "bob", url: "http://localhost:8080/login", reason: "a customer account" }));
		await s.engine.onSessionEnd(round2.id);
		answerRequest(s.t.db, r2.request_id, { choice: LOGIN_DECLINE }, "cli");
		s.engine.applyAnswers();
		await sleep(60);
		assert.equal(opened.length, 1);
		const round3 = s.sessions.filter((x) => x.role === "planner")[2]!;
		assert.match(round3.prompts[0]!, /The user declined your login request #\d+ \("bob"\)\. Nothing was saved/);
		assert.match(renderOverviewText(s.t.db, run.id), /"bob": not saved \(the user declined to open the window\)/);
		assert.equal(pendingRequests(s.t.db, run.id).length, 0);
	} finally {
		s.t.cleanup();
	}
});

test("the front session's login: it waits for the window and returns what was saved; a declined window opens nothing", async () => {
	const s = setup(undefined);
	try {
		const run = await active(s);
		const ran: UserRequest[] = [];
		const binding = getBinding(s.t.db, "front")!;
		const tool = SECURITY_TOOLS.find((x) => x.name === "request_user_login")!;
		const login: CallContext["login"] = {
			env: (r) => env(s.t.dir, r.id),
			run: async (req) => {
				ran.push(req);
				return { saved: true, state_file: "x.json" };
			},
		};
		const answering = (choice: (options: string[]) => string): CallContext["ask"] => async (r) => {
			answerRequest(s.t.db, r.id, { choice: choice(r.payload.options as string[]) }, "form");
			return getRequest(s.t.db, r.id)!;
		};
		const ctx = (ask: CallContext["ask"]) => ({ db: s.t.db, role: "planner" as const, cwd: s.t.dir, binding, engine: s.engine, ask, login });
		const result = JSON.parse(await callTool(tool, ctx(answering((o) => o[0]!)), { name: "alice", url: "http://localhost:8080/login", reason: "the admin account" }));
		assert.deepEqual(result, { saved: true, state_file: "x.json" });
		assert.equal(ran.length, 1);
		const declined = JSON.parse(await callTool(tool, ctx(answering(() => LOGIN_DECLINE)), { name: "bob", url: "http://localhost:8080/login", reason: "a customer" }));
		assert.equal(declined.saved, false);
		assert.equal(ran.length, 1);
		assert.equal(getRun(s.t.db, run.id)!.status, "active");
	} finally {
		s.t.cleanup();
	}
});

test("the sandbox host's login protocol: the host asks back while the window is open, and the plugin answers each question", async () => {
	const t = tempDir();
	const socket = join(t.dir, "host.sock");
	const seen: unknown[] = [];
	const server = createServer((c) => {
		let buf = "";
		let step = 0;
		c.on("data", (d) => {
			buf += d.toString();
			for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) {
				const line = JSON.parse(buf.slice(0, nl));
				buf = buf.slice(nl + 1);
				seen.push(line);
				if (step === 0) c.write(`${JSON.stringify({ t: "ask", step: "wait" })}\n`);
				else if (step === 1) c.write(`${JSON.stringify({ t: "ask", step: "check", check: { url: "u", final_url: "f", title: "t", passed: false } })}\n`);
				else c.end(`${JSON.stringify({ t: "r", result: saved() })}\n`);
				step++;
			}
		});
	});
	await new Promise<void>((r) => server.listen(socket, () => r()));
	try {
		const result = await loginRequest(socket, { name: "alice", url: "http://x/", dir: "/tmp", observe: false, channel: "chromium", timeoutMs: 1000 }, { waitForUser: async () => true, onCheckFailed: async () => "save" });
		assert.equal(result.saved, true);
		assert.deepEqual(seen, [{ login: { name: "alice", url: "http://x/", dir: "/tmp", observe: false, channel: "chromium", timeoutMs: 1000 }, command: "", cwd: "", env: {} }, { answer: true }, { answer: "save" }]);
	} finally {
		server.close();
		t.cleanup();
	}
});

test("v13: requests of an older database are kept and the table accepts logins", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		t.db.exec(`DROP TABLE user_requests;
CREATE TABLE user_requests (
  id          INTEGER PRIMARY KEY,
  run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN ('questions','policy','decision')),
  asked_by    TEXT NOT NULL,
  title       TEXT NOT NULL,
  body        TEXT NOT NULL,
  payload     TEXT NOT NULL DEFAULT '{}',
  digest      TEXT NOT NULL,
  state       TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','answered','cancelled')),
  answer      TEXT,
  via         TEXT,
  created_at  TEXT NOT NULL,
  answered_at TEXT
);
CREATE INDEX idx_requests_run ON user_requests(run_id, state);`);
		t.db.prepare("INSERT INTO user_requests(id, run_id, kind, asked_by, title, body, digest, created_at) VALUES (5, ?, 'decision', 'planner', 'q', 'b', 'd', '2025-01-01T00:00:00Z')").run(run.id);
		t.db.prepare("UPDATE meta SET value = '12' WHERE key = 'schema_version'").run();
		t.db.close();
		const db = openDb(t.path);
		try {
			assert.equal(getRequest(db, 5)!.title, "q");
			const login = createRequest(db, { runId: run.id, kind: "login", askedBy: "planner", title: "login", body: "b" });
			assert.equal(login.kind, "login");
			assert.equal(getRun(db, run.id)!.auto_mode, 0);
			const cols = (db.prepare("PRAGMA table_info(runs)").all() as Array<{ name: string }>).map((c) => c.name);
			assert.ok(cols.includes("auto_mode"));
			assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_requests_run'").get());
		} finally {
			db.close();
		}
	} finally {
		t.cleanup();
	}
});
