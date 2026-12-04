// The sandbox never reaches the web UI (docs/web-ui/ARCHITECTURE.md §5.6): a review target on this
// machine may be allowed by the rules, and with it every port of 127.0.0.1. Connections to the web
// UI's port on a loopback address are refused before the rules are read. Names that resolve to a
// loopback address count too.
import { lookup } from "node:dns/promises";
import { canonicalHost, isLoopbackHost } from "../policy/policy.ts";
import { directoryKey, machineAddresses, WEB_SLOT, webUiPort } from "./instance.ts";

export const WEB_UI_REFUSAL = "the opencode-security web UI is never reachable from the sandbox";

/**
 * True for an address that reaches this machine: loopback, the unspecified 0.0.0.0 and ::, and the
 * addresses of its network interfaces (the web UI listens on all of them).
 */
export function reachesThisMachine(host: string): boolean {
	let h = canonicalHost(host);
	// URL parsing spells numeric forms (0x7f000001, 2130706433, 127.1) as dotted quads.
	try {
		h = canonicalHost(new URL(`http://${h.includes(":") ? `[${h}]` : h}/`).hostname);
	} catch {
		// not a host URL can carry; judged as spelled
	}
	return isLoopbackHost(h) || h === "0.0.0.0" || h === "::" || /^0+(\.0+){0,3}$/.test(h) || machineAddresses().some((a) => a.toLowerCase() === h.toLowerCase());
}

/**
 * Ports of web UIs this process should refuse: the one recorded for the directory (workers read it),
 * and the one this process serves for it itself, known from memory and so whatever the record says.
 */
function webUiPorts(cwd: string): number[] {
	const own = (globalThis as Record<symbol, { servers: Map<string, { running: boolean; port: number }> } | undefined>)[WEB_SLOT]?.servers.get(directoryKey(cwd));
	return [webUiPort(cwd), own?.running ? own.port : undefined].filter((p): p is number => !!p);
}

async function defaultResolve(host: string): Promise<string[]> {
	try {
		return (await lookup(host, { all: true, verbatim: true })).map((r) => r.address);
	} catch {
		return [];
	}
}

/** The reason to refuse a connection to host:port, or undefined when it is not the web UI. */
export async function webUiRefusal(cwd: string, host: string, port: number | undefined, resolve: (host: string) => Promise<string[] | undefined> = defaultResolve): Promise<string | undefined> {
	if (port === undefined || !webUiPorts(cwd).includes(port)) return undefined;
	if (reachesThisMachine(host)) return WEB_UI_REFUSAL;
	const addresses = (await resolve(canonicalHost(host))) ?? [];
	return addresses.some(reachesThisMachine) ? WEB_UI_REFUSAL : undefined;
}
