#!/usr/bin/env node
// opencode-security: patch the pinned sandbox runtime. Three independent patches:
// 1. inspected HTTPS goes through the organization proxy (docs/DESIGN.md 16.12, described below);
// 2. the proxy's judges learn which command a connection belongs to (docs/DESIGN.md 26.7; see ATTRIBUTION_EDITS);
// 3. in inspection mode, opencode-security decides each tunnel the proxy cannot read (docs/DESIGN.md 28.5; see TUNNEL_EDITS).
//
// sandbox-runtime 0.0.83 terminates TLS to read HTTP requests, but opens the connection to the target
// directly even when a parent (organization) proxy is configured; its source marks this as a TODO.
// Behind a proxy that is the only way out, inspected HTTPS requests then fail with 502. This patch
// makes that connection use the runtime's own CONNECT-tunnel helper. Certificate verification and the
// pinning of the target name are unchanged.
//
// Runs after install (package.json postinstall) and by hand: node scripts/patch-srt.mjs [--check]
// It only touches the exact version it was written for, is idempotent, and never fails an install.
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";

const SUPPORTED = "0.0.83";
const MARKER = "opencode-security patch";
const check = process.argv.includes("--check");

const EDITS = [
	{
		file: "http-proxy.js",
		find: `                        upstreamCA: options.tlsTerminateUpstreamCA,
                        lookup,`,
		replace: `                        upstreamCA: options.tlsTerminateUpstreamCA,
                        // ${MARKER}: route the terminated upstream leg through the parent proxy
                        parentProxyUrl: options.parentProxy && !shouldBypassParentProxy(options.parentProxy, hostname)
                            ? selectParentProxyUrl(options.parentProxy, { isHttps: true })
                            : undefined,
                        lookup,`,
	},
	{
		file: "tls-terminate-proxy.js",
		find: `import { checkServerIdentity, TLSSocket } from 'node:tls';`,
		replace: `import { checkServerIdentity, TLSSocket, connect as tlsConnectUpstream } from 'node:tls'; // ${MARKER}`,
	},
	{
		file: "tls-terminate-proxy.js",
		find: `import { directRequestOptions, formatAuthority,`,
		replace: `import { connectViaParentProxy, directRequestOptions, formatAuthority,`,
	},
	{
		file: "tls-terminate-proxy.js",
		find: `    let vetted;
    return {
        agent,
        address() {`,
		replace: `    // ${MARKER}: with a parent proxy for this host, open the upstream TLS inside a CONNECT
    // tunnel through it. The proxy resolves the name, so there is no direct dial to vet.
    if (target.parentProxyUrl) {
        agent.createConnection = (_options, callback) => {
            connectViaParentProxy(target.parentProxyUrl, target.hostname, target.port).then(tunnel => {
                const secure = tlsConnectUpstream({
                    socket: tunnel,
                    servername: target.hostname,
                    checkServerIdentity: (_host, cert) => checkServerIdentity(target.hostname, cert),
                    ...(target.upstreamCA ? { ca: target.upstreamCA } : {}),
                });
                callback(null, secure);
            }, err => callback(err));
        };
        return {
            agent,
            address: () => Promise.resolve({ host: target.hostname, port: target.port, servername: target.hostname }),
            forgetAddress() { },
        };
    }
    let vetted;
    return {
        agent,
        address() {`,
	},
];

// A second, independent patch: hand the proxy's judges the id of the command a connection belongs to
// (docs/DESIGN.md §26.7, spikes/REPORT.md S8-12). The runtime attributes every proxied connection to a
// command through the proxy user name, but keeps that to itself; opencode-security needs it to let the
// user's login window, and only that window, through hosts the policy does not cover while recording them.
const ATTRIBUTION_MARKER = "opencode-security attribution";
const ATTRIBUTION_EDITS = [
	{
		file: "sandbox-manager.js",
		find: `await sandboxAskCallback({ host, port });`,
		replace: `await sandboxAskCallback({ host, port, encodedCommand }); // ${ATTRIBUTION_MARKER}`,
	},
	{
		file: "http-proxy.js",
		find: `                    target: { host: hostname, port },
                    requestTarget: read?.spelled ?? requestTarget,`,
		replace: `                    encodedCommand: auth.encodedCommand, // ${ATTRIBUTION_MARKER}
                    target: { host: hostname, port },
                    requestTarget: read?.spelled ?? requestTarget,`,
	},
	{
		file: "http-proxy.js",
		find: `                        hostname,
                        port,
                        upstreamCA: options.tlsTerminateUpstreamCA,`,
		replace: `                        hostname,
                        port,
                        encodedCommand: auth.encodedCommand,
                        upstreamCA: options.tlsTerminateUpstreamCA,`,
	},
	{
		file: "tls-terminate-proxy.js",
		find: `            sni,
            target: { host: target.hostname, port: target.port },`,
		replace: `            sni,
            encodedCommand: target.encodedCommand, // ${ATTRIBUTION_MARKER}
            target: { host: target.hostname, port: target.port },`,
	},
];

// A third, independent patch (docs/DESIGN.md §28.5): in inspection mode the runtime refuses every
// tunnel it cannot read (refuseOpaqueTunnels), for all hosts, so SSH to a server without HTTP rules
// is refused because another host has them. The patch asks a decideOpaqueTunnel function, attached
// to filterRequest, about each such tunnel with its first bytes; opencode-security lets SSH through to
// destinations no http.request rule covers. Without the function the runtime behaves as before.
const TUNNEL_MARKER = "opencode-security opaque-tunnel";
const TUNNEL_EDITS = [
	{
		file: "http-proxy.js",
		find: `                if (options.refuseOpaqueTunnels) {
                    logForDebugging(\`[tls-terminate] non-TLS bytes on CONNECT \${hostname}:\${port}; refused (refuseOpaqueTunnels)\`);
                    options.onFilterRequestDenied?.({
                        method: 'CONNECT',
                        url: formatAuthority(hostname, port, 0),
                        reason: 'tunnel carries no TLS and cannot be inspected',
                        encodedCommand: auth.encodedCommand,
                    });
                    socket.destroy();
                    return;
                }`,
		replace: `                // ${TUNNEL_MARKER}: the embedder may let this tunnel through (decided on its first bytes)
                const tunnelVerdict = options.refuseOpaqueTunnels && typeof options.filterRequest?.decideOpaqueTunnel === 'function'
                    ? await Promise.resolve(options.filterRequest.decideOpaqueTunnel({ host: hostname, port, head: peeked.head, encodedCommand: auth.encodedCommand })).catch(() => undefined)
                    : undefined;
                if (options.refuseOpaqueTunnels && !tunnelVerdict?.allow) {
                    logForDebugging(\`[tls-terminate] non-TLS bytes on CONNECT \${hostname}:\${port}; refused (refuseOpaqueTunnels)\`);
                    options.onFilterRequestDenied?.({
                        method: 'CONNECT',
                        url: formatAuthority(hostname, port, 0),
                        reason: tunnelVerdict?.reason ?? 'tunnel carries no TLS and cannot be inspected',
                        encodedCommand: auth.encodedCommand,
                    });
                    socket.destroy();
                    return;
                }
                if (clientGone || socket.destroyed) {
                    socket.destroy();
                    return;
                }`,
	},
];

const PATCHES = [
	{ name: "organization-proxy", marker: MARKER, edits: EDITS },
	{ name: "attribution", marker: ATTRIBUTION_MARKER, edits: ATTRIBUTION_EDITS },
	{ name: "opaque-tunnel", marker: TUNNEL_MARKER, edits: TUNNEL_EDITS },
];

function apply(dir, patch) {
	const sources = new Map();
	const read = (file) => sources.get(file) ?? sources.set(file, readFileSync(join(dir, file), "utf8")).get(file);
	if ([...new Set(patch.edits.map((e) => e.file))].every((f) => read(f).includes(patch.marker))) return "already applied";
	if (check) return "not applied";
	// Validate every edit before writing anything, so a file is never left half patched.
	for (const e of patch.edits) {
		const text = read(e.file);
		if (text.includes(patch.marker)) return `skipped: ${e.file} is partly patched; reinstall @anthropic-ai/sandbox-runtime and run this script again`;
		if (text.split(e.find).length !== 2) return `skipped: ${e.file} does not look like sandbox-runtime ${SUPPORTED} (expected code not found)`;
	}
	for (const e of patch.edits) sources.set(e.file, read(e.file).replace(e.find, () => e.replace));
	for (const [file, text] of sources) writeFileSync(join(dir, file), text);
	return "applied";
}

function main() {
	const require = createRequire(import.meta.url);
	let entry;
	try {
		entry = require.resolve("@anthropic-ai/sandbox-runtime");
	} catch {
		return PATCHES.map((p) => [p.name, "skipped: @anthropic-ai/sandbox-runtime is not installed"]);
	}
	const dist = dirname(entry);
	const version = JSON.parse(readFileSync(join(dist, "..", "package.json"), "utf8")).version;
	if (version !== SUPPORTED) return PATCHES.map((p) => [p.name, `skipped: sandbox-runtime ${version} is not the version this patch was written for (${SUPPORTED})`]);
	return PATCHES.map((p) => {
		try {
			return [p.name, apply(join(dist, "sandbox"), p)];
		} catch (error) {
			return [p.name, `skipped: ${error.message}`];
		}
	});
}

let results;
try {
	results = main();
} catch (error) {
	results = PATCHES.map((p) => [p.name, `skipped: ${error.message}`]);
}
for (const [name, result] of results) console.log(`opencode-security: sandbox-runtime ${name} patch ${result}`);
if (check && results.some(([, result]) => result !== "already applied")) process.exitCode = 1;
