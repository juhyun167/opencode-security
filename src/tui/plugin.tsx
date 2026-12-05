// opencode-security in the opencode terminal UI (docs/DESIGN.md §4.7): the run's status under the
// prompt, the dialogs in which the user confirms the scope and approves the network policy, and a
// control panel (its own key, ctrl+] by default, or the command palette) with the run state and the switches of the rules of engagement.
// It talks to the server plugin through its RPC (src/rpc.ts) only.
import { Plugin } from "@opencode/plugin/tui";
import { createSignal, For, Show } from "solid-js";
import { type RpcRequest, type RpcState, SecurityRpc } from "../rpc.ts";

const EMPTY: RpcState = { run: null, status: "", requests: [], policy: null, overview: "", web: null };
const POLL_MS = 1000;
/** The mark before the status of a run that is at work: one frame every SPIN_MS. */
const SPIN_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SPIN_MS = 80;
/** The control panel's key until the server says which one the settings name (panelShortcut). */
const DEFAULT_PANEL_KEY = "ctrl+]";

type Choice = { key: string; label: string; description?: string; value: string };

export default Plugin.define({
	id: "opencode-security.tui",
	setup(context) {
		const rpc = context.client.rpc(SecurityRpc as never) as unknown as {
			state(input: Record<string, unknown>, options?: unknown): Promise<RpcState>;
			answer(input: { id: number; answer: unknown }, options?: unknown): Promise<{ ok: boolean }>;
			toggle(input: { rules?: Record<string, boolean>; advisories?: Record<string, boolean> }, options?: unknown): Promise<{ version?: number; error?: string }>;
			web(input: Record<string, unknown>, options?: unknown): Promise<{ text?: string; error?: string }>;
			runs(input: Record<string, unknown>, options?: unknown): Promise<{ runs: Array<{ id: number; status: string; live: boolean; request: string; findings: number }> }>;
			deletion(input: { id: number }, options?: unknown): Promise<{ text?: string; error?: string }>;
			deleteRun(input: { id: number }, options?: unknown): Promise<{ message?: string; error?: string }>;
		};
		const client = `${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
		const at = () => (context.location ? { location: context.location } : undefined);
		const [state, setState] = createSignal<RpcState>(EMPTY);
		/** The control panel's key; "none" leaves it to the command palette. */
		const panelKey = () => state().panelShortcut ?? DEFAULT_PANEL_KEY;
		const panelHint = () => (panelKey() === "none" ? "the control panel (ctrl+p)" : `the control panel (${panelKey()})`);
		/** The request whose dialog is open, and those the user closed without answering (offered again in the panel). */
		let open: number | undefined;
		/** Closes the dialog of the open request without an answer. */
		let closeOpen: (() => void) | undefined;
		const dismissed = new Set<number>();
		const theme = () => context.theme;
		const toast = (message: string, variant: "info" | "error" | "success" = "info") => context.ui.toast.show({ title: "Security review", message, variant });

		/** The port of the web UI whose link was shown already. */
		let announced: number | undefined;
		const refresh = async (overview = false): Promise<RpcState> => {
			try {
				// A server without the plugin, or a directory without a run, answers with an error or nothing.
				const next = (await rpc.state({ client, ...(overview ? { overview: true } : {}) }, at())) ?? EMPTY;
				setState(next);
				// The web UI came up with a run: show its address once.
				if (next.web && next.run?.live && announced !== next.web.port) {
					announced = next.web.port;
					void rpc
						.web({}, at())
						.then((link) => link.text && context.ui.toast.show({ title: "Security review: web UI", message: `${link.text}\n/security-review web shows it again.`, variant: "info", duration: 30_000 }))
						.catch(() => {});
				}
				return next;
			} catch {
				setState(EMPTY);
				return EMPTY;
			}
		};

		// ── answering requests ──────────────────────────────────────
		const send = async (req: RpcRequest, answer: unknown) => {
			try {
				await rpc.answer({ id: req.id, answer }, at());
			} catch (error) {
				toast(`The answer to request #${req.id} was not recorded: ${error instanceof Error ? error.message : String(error)}`, "error");
			}
			void refresh();
		};

		/** A dialog with a text that scrolls and choices picked with one key each. Resolves undefined when closed. */
		const choose = (title: string, body: string, choices: Choice[], free?: { key: string; label: string }): Promise<Choice | "free" | undefined> =>
			new Promise((resolve) => {
				let settled = false;
				const done = (value: Choice | "free" | undefined) => {
					if (settled) return;
					settled = true;
					closeOpen = undefined;
					resolve(value);
					context.ui.dialog.clear();
				};
				closeOpen = () => done(undefined);
				context.ui.dialog.show(
					() => {
						context.keymap.layer(() => ({
							mode: "modal",
							commands: [
								...choices.map((c) => ({ bind: c.key, title: c.label, group: "Security review", run: () => done(c) })),
								...(free ? [{ bind: free.key, title: free.label, group: "Security review", run: () => done("free" as const) }] : []),
							],
						}));
						return (
							<box flexDirection="column" paddingLeft={2} paddingRight={2} paddingTop={1} paddingBottom={1} gap={1}>
								<text fg={theme().text.feedback.warning.base}>{title}</text>
								<scrollbox maxHeight={22} focused>
									<text fg={theme().text.base}>{body}</text>
								</scrollbox>
								<box flexDirection="column">
									<For each={choices}>
										{(c) => (
											<box flexDirection="row" gap={1}>
												<text fg={theme().text.feedback.warning.base}>{c.key}</text>
												<text fg={theme().text.base}>{c.label}</text>
												<Show when={c.description}>
													<text fg={theme().text.muted}>{c.description}</text>
												</Show>
											</box>
										)}
									</For>
									<Show when={free}>
										<box flexDirection="row" gap={1}>
											<text fg={theme().text.feedback.warning.base}>{free!.key}</text>
											<text fg={theme().text.base}>{free!.label}</text>
										</box>
									</Show>
								</box>
								<text fg={theme().text.muted}>esc closes without answering; {panelHint()} opens it again</text>
							</box>
						);
					},
					() => done(undefined),
				);
				context.ui.dialog.set({ size: "xlarge" });
			});

		const present = async (req: RpcRequest): Promise<void> => {
			open = req.id;
			try {
				if (req.kind === "policy") {
					const picked = await choose(req.title, req.body, [{ key: "y", label: "Approve", description: "in force at once for every command of the run", value: "approve" }, { key: "n", label: "Reject", description: "nothing changes", value: "reject" }], { key: "e", label: "Reject and say what should change" });
					if (picked === undefined) return void dismissed.add(req.id);
					if (picked === "free") {
						const feedback = await context.ui.dialog.prompt({ title: "What should change in the policy?", placeholder: "for example: also allow the staging host" });
						return void (await send(req, { approved: false, ...(feedback?.trim() ? { feedback: feedback.trim() } : {}) }));
					}
					return void (await send(req, { approved: picked.value === "approve" }));
				}
				const questions =
					req.kind === "questions"
						? (req.payload.questions as Array<{ question: string; header: string; options: Array<{ label: string; description?: string }> }>)
						: [{ question: String(req.payload.question ?? req.body), header: req.title || "Decision", options: ((req.payload.options ?? []) as string[]).map((label, i) => ({ label, description: (req.payload.descriptions ?? [])[i] as string | undefined })) }];
				const answers: string[][] = [];
				for (const [i, q] of questions.entries()) {
					const picked = await choose(
						questions.length > 1 ? `${q.header} (${i + 1} of ${questions.length})` : q.header || req.title,
						q.question,
						q.options.map((o, n) => ({ key: String(n + 1), label: o.label, ...(o.description ? { description: o.description } : {}), value: o.label })),
						{ key: "t", label: "Type your own answer" },
					);
					if (picked === undefined) return void dismissed.add(req.id);
					if (picked === "free") {
						const typed = await context.ui.dialog.prompt({ title: q.header || "Your answer", description: q.question.split("\n")[0]?.slice(0, 200) });
						if (!typed?.trim()) return void dismissed.add(req.id);
						answers.push([typed.trim()]);
					} else answers.push([picked.value]);
				}
				await send(req, req.kind === "questions" ? { answers } : { choice: answers[0]?.join(", ") ?? "" });
			} finally {
				open = undefined;
			}
		};

		const tick = async () => {
			const next = await refresh();
			if (open !== undefined) {
				// Answered elsewhere while its dialog is open (the terminal wrapper, the form, or auto mode): the dialog closes.
				if (closeOpen && !next.requests.some((r) => r.id === open)) {
					closeOpen();
					toast(`Request #${open} was answered elsewhere${next.run?.auto ? " (auto mode answers what you do not answer in time)" : ""}.`, "info");
				}
				return;
			}
			const req = next.requests.find((r) => !dismissed.has(r.id));
			if (req) void present(req);
		};
		const timer = setInterval(() => void tick(), POLL_MS);
		void tick();

		// ── the status under the prompt ─────────────────────────────
		// A run at work (live and not paused) has a turning mark before its status; other runs have none.
		const [frame, setFrame] = createSignal(0);
		const spinning = () => !!state().run?.live && !state().run?.paused;
		const spinTimer = setInterval(() => {
			if (spinning()) setFrame((f) => (f + 1) % SPIN_FRAMES.length);
		}, SPIN_MS);
		context.ui.slot({
			append: "prompt.footer.status",
			render: () => (
				<Show when={state().status}>
					<box flexShrink={1}>
						<text fg={state().requests.length ? theme().text.feedback.warning.base : theme().text.muted} wrapMode="none">
							{spinning() ? `${SPIN_FRAMES[frame()]} ` : ""}
							{state().status}
							{panelKey() === "none" ? "" : ` · ${panelKey()} panel`}
						</text>
					</box>
				</Show>
			),
		});

		// ── the control panel ───────────────────────────────────────
		const command = (text: string) => {
			const route = context.ui.router.current();
			if (route.type !== "session") return toast("Open the session of the security review first.", "error");
			void context.client.session.command({ sessionID: route.sessionID, name: "security-review", text } as never).catch((error: unknown) => toast(error instanceof Error ? error.message : String(error), "error"));
		};
		const showText = (title: string, body: string) => {
			context.ui.dialog.show(() => (
				<box flexDirection="column" paddingLeft={2} paddingRight={2} paddingTop={1} paddingBottom={1} gap={1}>
					<text fg={theme().text.feedback.warning.base}>{title}</text>
					<scrollbox maxHeight={28} focused>
						<text fg={theme().text.base}>{body}</text>
					</scrollbox>
					<text fg={theme().text.muted}>esc closes</text>
				</box>
			));
			context.ui.dialog.set({ size: "xlarge" });
		};
		const rules = async (): Promise<void> => {
			const policy = (await refresh()).policy;
			if (!policy) return toast("No policy has been approved yet: every connection is refused.");
			type Item = { kind: "rule"; id: string; off: boolean } | { kind: "advisory"; text: string; off: boolean };
			const picked = await context.ui.dialog.select<Item>({
				title: `Rules of engagement (policy v${policy.version}): enter switches one on or off`,
				options: [
					...policy.rules.map((r) => ({ title: `${r.disabled ? "[off]" : "[on] "} ${r.text}`, value: { kind: "rule" as const, id: r.id, off: r.disabled }, category: "Rules" })),
					...policy.advisories.map((a) => ({ title: `${a.off ? "[off]" : "[on] "} ${a.text}`, value: { kind: "advisory" as const, text: a.text, off: a.off }, category: "Advisories (not enforced)" })),
				],
			});
			if (!picked) return;
			const result = await rpc.toggle(picked.kind === "rule" ? { rules: { [picked.id]: !picked.off } } : { advisories: { [picked.text]: !picked.off } }, at()).catch((error: unknown) => ({ error: error instanceof Error ? error.message : String(error) }) as { version?: number; error?: string });
			if (result.error) toast(result.error, "error");
			else if (result.version) toast(`Policy v${result.version} is in force for every command of the run.`, "success");
			return rules();
		};
		/** The web UI's address, in a dialog the user can copy from. */
		const webLink = async (): Promise<void> => {
			try {
				const link = await rpc.web({}, at());
				if (link.text) showText("Security review: web UI", link.text);
				else toast(link.error ?? "The web UI is not available.", "error");
			} catch (error) {
				toast(error instanceof Error ? error.message : String(error), "error");
			}
		};
		/** The runs of this directory; choosing one offers to delete it, after showing what goes. */
		const runs = async (): Promise<void> => {
			try {
				const list = (await rpc.runs({}, at())).runs;
				if (!list.length) return toast("No runs are recorded in this directory.");
				const id = await context.ui.dialog.select<number>({
					title: "Runs of this directory: enter deletes the chosen one, after a confirmation",
					options: list.map((r) => ({ title: `#${r.id} ${r.status}${r.live ? " (live)" : ""} · ${r.findings} finding(s)`, description: r.request, value: r.id })),
				});
				if (id === undefined) return;
				if (list.find((r) => r.id === id)?.live) return toast(`Run #${id} is live: stop it first. Stopping offers to delete it.`, "error");
				const preview = await rpc.deletion({ id }, at());
				if (!preview.text) return toast(preview.error ?? "The run cannot be deleted.", "error");
				const picked = await choose(`Delete run #${id}?`, preview.text, [{ key: "n", label: "Keep", value: "keep" }, { key: "y", label: "Delete", description: "cannot be undone", value: "delete" }]);
				if (picked === "free" || picked?.value !== "delete") return;
				const result = await rpc.deleteRun({ id }, at());
				toast(result.message ?? result.error ?? "", result.error ? "error" : "success");
			} catch (error) {
				toast(error instanceof Error ? error.message : String(error), "error");
			}
		};
		const panel = async (): Promise<void> => {
			const s = await refresh();
			if (!s.run) return toast("There is no security review run in this directory. Start one with /security-review <request>.");
			const picked = await context.ui.dialog.select<string>({
				title: `Security review run #${s.run.id} (${s.run.paused ? "paused" : s.run.status})`,
				options: [
					...s.requests.map((r) => ({ title: `Answer request #${r.id}: ${r.title}`, value: `request:${r.id}`, category: "Waiting for you" })),
					{ title: "Run state", description: "scope, goals, plan, intents, findings", value: "overview", category: "Review" },
					{ title: "Rules of engagement", description: "the policy in force; switch rules on or off", value: "rules", category: "Review" },
					{ title: "Runs", description: "the runs of this directory; delete one", value: "runs", category: "Review" },
					{ title: "Web UI", description: s.web ? `its address: http://127.0.0.1:${s.web.port}/` : "start it and show its address", value: "web", category: "Review" },
					...(s.run.live && !s.run.paused ? [{ title: "Pause the run", value: "pause", category: "Run" }] : []),
					...(s.run.live && s.run.paused ? [{ title: "Resume the run", value: "resume", category: "Run" }] : []),
					...(s.run.live
						? [
								s.run.auto
									? { title: "Switch auto mode off", description: "requests wait for your answer again", value: "auto off", category: "Run" }
									: { title: "Switch auto mode on", description: "requests you do not answer in time are answered for you", value: "auto on", category: "Run" },
							]
						: []),
					...(s.run.live ? [{ title: "Stop the run", description: "a partial report is written", value: "stop", category: "Run" }] : []),
					...(!s.run.live ? [{ title: "Write the consolidated report", description: "./security-review.md", value: "report", category: "Run" }] : []),
				],
			});
			if (!picked) return;
			if (picked.startsWith("request:")) {
				const req = s.requests.find((r) => `request:${r.id}` === picked);
				if (req) {
					dismissed.delete(req.id);
					if (open === undefined) void present(req);
				}
			} else if (picked === "overview") showText(`Security review run #${s.run.id}`, (await refresh(true)).overview || "(nothing recorded yet)");
			else if (picked === "rules") void rules();
			else if (picked === "web") void webLink();
			else if (picked === "runs") void runs();
			else command(picked);
		};
		context.keymap.layer(() => ({
			mode: "global",
			commands: [
				{
					id: "opencode-security.panel",
					title: "Security review: control panel",
					description: "open the control panel: run state, requests waiting for you, rules, runs, web UI",
					group: "Security review",
					palette: true,
					// A key of its own, not a slash command: opencode lists a slash command of the terminal UI and the
					// server's /security-review side by side, so the same name would appear twice in the completion list.
					bind: panelKey() === "none" ? false : panelKey(),
					run: () => void panel(),
				},
			],
		}));

		return () => {
			clearInterval(timer);
			clearInterval(spinTimer);
		};
	},
});
