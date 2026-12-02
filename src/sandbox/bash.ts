// Notes appended to the output of sandboxed commands (refusals, upstream failures, direct connections).
// The pi-free part of pi-security's sandbox/bash.ts; the command itself runs in the sidecar (src/sidecar/host.ts).
import type { CommandSandbox, SandboxFs } from "./runtime.ts";

export type BashMode =
	/** Run as pi normally does (no live run, or the user accepted running without the sandbox). */
	| { kind: "direct" }
	/** Run inside the sandbox with the given file configuration (record files protected). */
	| { kind: "sandbox"; sandbox: CommandSandbox; fs: SandboxFs; upstream: boolean; /** The policy has HTTP rules: requests must be inspected. */ inspect?: boolean; onRefused?: (lines: string[], command: string) => void }
	/** Do not run: the sandbox is required but not working. */
	| { kind: "refuse"; reason: string };

export const POLICY_NOTE_PREFIX = "[opencode-security policy]";

/** Refusal of a tunnel by a runtime without the opaque-tunnel patch: every non-HTTP protocol, for every host. */
const UNPATCHED_TUNNEL = /tunnel carries no TLS and cannot be inspected/;

export function refusalNote(lines: string[]): string {
	const shown = lines.slice(0, 8).map((l) => `  ${l}`);
	return [
		...(lines.some((l) => UNPATCHED_TUNNEL.test(l))
			? [
					`${POLICY_NOTE_PREFIX} HTTP inspection is on for this run (it has http.request rules). In this sandbox the proxy then refuses every protocol it cannot read, SSH included, for every host; a net.connect rule does not change this. Only the user can decide to drop the http.request rules (or run npm run patch-srt, which lets SSH reach destinations without HTTP rules).`,
				]
			: []),
		`${POLICY_NOTE_PREFIX} The approved rules of engagement blocked ${lines.length === 1 ? "a connection or request" : `${lines.length} connections or requests`} of this command. This is a opencode-security decision, not the target's defense:`,
		...shown,
		...(lines.length > shown.length ? [`  ... and ${lines.length - shown.length} more`] : []),
		"Do not retry through other tools, proxies, raw sockets, or encodings. Continue within the approved policy; record the attempt as an out-of-scope fact if it matters.",
	].join("\n");
}

const UPSTREAM_FAILURE = /(CONNECT tunnel failed, response 502|502 Bad Gateway|Tunnel connection failed: 502|Proxy returns "HTTP\/1\.1 502)/;

export function upstreamNote(): string {
	return `${POLICY_NOTE_PREFIX} The policy allowed this connection, but the organization's upstream proxy refused or failed it (HTTP 502 from the sandbox proxy). This is not a policy block; check the upstream proxy settings or credentials.`;
}

/**
 * Errors of a program that connected directly instead of through the sandbox proxy: the operating
 * system refuses the connection (macOS), the network is missing (Linux), or the name lookup fails
 * (no DNS in the sandbox). The rules of engagement were never asked (docs/DESIGN.md §28.3).
 */
const DIRECT_FAILURE =
	/(connect(ion)?\b[^\n]*Operation not permitted|\[Errno 1\] Operation not permitted|connect EPERM|Network is unreachable|ENETUNREACH|Could not resolve hostname|nodename nor servname provided|Temporary failure in name resolution|Name or service not known|getaddrinfo (ENOTFOUND|EAI_AGAIN)|No address associated with hostname)/;

/** True when command output looks like a direct connection the sandbox stopped. */
export function isDirectFailure(output: string): boolean {
	return DIRECT_FAILURE.test(output);
}

/** bubblewrap could not set up the sandbox, so the command never started (docs/DESIGN.md §29). */
const START_FAILURE = /^bwrap: (Can't|Unable|Creating|execvp|No permissions|setting up)/m;

export function isStartFailure(output: string): boolean {
	return START_FAILURE.test(output);
}

export function startNote(): string {
	return `${POLICY_NOTE_PREFIX} The sandbox could not start this command (the "bwrap:" line above), so it did not run at all. This is not a policy refusal and not the target's behavior. Run the same command again once; if it fails the same way, record it as a tooling problem and do not work around the sandbox.`;
}

export function directNote(): string {
	return `${POLICY_NOTE_PREFIX} If a connection failed here with "Operation not permitted", "Network is unreachable", or a name lookup error, the program tried to connect directly. In the sandbox only connections through its proxy reach the network, and a direct one fails before the rules of engagement are checked: this is neither a policy refusal nor the target's behavior. Use an HTTP client (curl, Python, Node, Java: they use the proxy by themselves), ssh, scp, or sftp (routed through the proxy here), or pisec-connect HOST PORT for other TCP protocols (stdin and stdout relay; -w SECONDS ends it after SECONDS without data). UDP and ICMP do not work.`;
}

