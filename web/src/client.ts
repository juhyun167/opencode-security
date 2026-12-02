// Access and data for the page (docs/web-ui/ARCHITECTURE.md §4, §5.3): the one-time code is
// exchanged for the session token, every API call carries it, and one stream tells the page when
// the records changed. The page then fetches again only what it shows; unchanged answers are 304.
import { useEffect, useRef, useState } from "preact/hooks";

const TOKEN_KEY = "ocsec.token";

export type Access = "ok" | "none" | "revoked";
export type Connection = "connecting" | "live" | "reconnecting" | "disconnected" | "ended";

type Listener = () => void;

/** A small store the components read with useStore(); set() notifies them. */
class Store<T> {
	private value: T;
	private listeners = new Set<Listener>();
	constructor(value: T) {
		this.value = value;
	}
	get(): T {
		return this.value;
	}
	set(value: T): void {
		if (Object.is(value, this.value)) return;
		this.value = value;
		for (const l of this.listeners) l();
	}
	subscribe(l: Listener): () => void {
		this.listeners.add(l);
		return () => this.listeners.delete(l);
	}
}

export const access = new Store<Access>("none");
export const connection = new Store<Connection>("connecting");
/** Moves on every change notice: resources fetch again when it does. */
export const dataVersion = new Store(0);
/** True while a background fetch has taken longer than two seconds (DESIGN.md §7). */
export const slow = new Store(false);
/** When the stream was last known to be open, for the "data from then" notice. */
export const lastLive = new Store<Date | undefined>(undefined);
export const endReason = new Store<string | undefined>(undefined);

export function useStore<T>(store: Store<T>): T {
	const [, force] = useState(0);
	useEffect(() => store.subscribe(() => force((n) => n + 1)), [store]);
	return store.get();
}

// The key stays in this browser, so the address opens the page again without the link.
function token(): string | null {
	return localStorage.getItem(TOKEN_KEY);
}

function revoke(): void {
	localStorage.removeItem(TOKEN_KEY);
	cache.clear();
	access.set("revoked");
	stopStream();
}

/** Read #k=<key> from the access link, keep it, and remove it from the address at once. */
export async function bootstrap(): Promise<void> {
	const key = /^#k=([A-Za-z0-9_-]+)$/.exec(location.hash)?.[1];
	if (key) {
		history.replaceState(null, "", location.pathname + location.search);
		localStorage.setItem(TOKEN_KEY, key);
		cache.clear();
	}
	access.set(token() ? "ok" : "none");
}

export class HttpError extends Error {
	readonly status: number;
	constructor(status: number, message: string) {
		super(message);
		this.status = status;
	}
}

const cache = new Map<string, { etag: string; data: unknown }>();

/** keep: false for addresses asked once (activity cursors), so the cache does not grow with them. */
export async function getJson<T>(path: string, keep = true): Promise<T> {
	const t = token();
	if (!t) {
		revoke();
		throw new HttpError(401, "no access");
	}
	const hit = cache.get(path);
	const res = await fetch(path, { headers: { Authorization: `Bearer ${t}`, ...(hit ? { "If-None-Match": hit.etag } : {}) } });
	if (res.status === 304 && hit) return hit.data as T;
	if (res.status === 401) {
		revoke();
		throw new HttpError(401, "no access");
	}
	if (!res.ok) {
		let message = `${res.status} ${res.statusText}`;
		try {
			message = ((await res.json()) as { error?: { message?: string } }).error?.message ?? message;
		} catch {
			// keep the status line
		}
		throw new HttpError(res.status, message);
	}
	const data = (await res.json()) as T;
	const etag = res.headers.get("ETag");
	if (etag && keep) cache.set(path, { etag, data });
	return data;
}

export interface Resource<T> {
	data: T | undefined;
	error: HttpError | undefined;
	/** True until the first answer for this path arrived. */
	loading: boolean;
	retry: () => void;
}

/**
 * Data of one API path, fetched again on every change notice. The last answer stays on screen
 * while the next one is fetched, and when a fetch fails.
 */
export function useResource<T>(path: string | null): Resource<T> {
	const version = useStore(dataVersion);
	const [state, setState] = useState<{ path: string | null; data?: T; error?: HttpError; loading: boolean }>({ path, loading: !!path });
	const [attempt, setAttempt] = useState(0);
	const current = useRef(path);
	current.current = path;
	const pathChanged = state.path !== path;
	useEffect(() => {
		if (!path) return;
		let done = false;
		const timer = setTimeout(() => !done && slow.set(true), 2000);
		getJson<T>(path)
			.then((data) => current.current === path && setState({ path, data, loading: false }))
			.catch((error: HttpError) => current.current === path && setState((s) => ({ path, data: s.path === path ? s.data : undefined, error, loading: false })))
			.finally(() => {
				done = true;
				clearTimeout(timer);
				slow.set(false);
			});
		return () => {
			done = true;
			clearTimeout(timer);
		};
	}, [path, version, attempt]);
	if (pathChanged) return { data: undefined, error: undefined, loading: !!path, retry: () => setAttempt((n) => n + 1) };
	return { data: state.data, error: state.error, loading: state.loading, retry: () => setAttempt((n) => n + 1) };
}

// ── the change stream ──────────────────────────────────────────────

let controller: AbortController | undefined;
let retryTimer: ReturnType<typeof setTimeout> | undefined;
let watchdog: ReturnType<typeof setTimeout> | undefined;
let lostSince: number | undefined;
const GIVE_UP_MS = 60_000;
const SILENCE_MS = 30_000;

function stopStream(): void {
	controller?.abort();
	controller = undefined;
	if (retryTimer) clearTimeout(retryTimer);
	if (watchdog) clearTimeout(watchdog);
}

function heard(): void {
	if (watchdog) clearTimeout(watchdog);
	watchdog = setTimeout(() => controller?.abort(), SILENCE_MS);
}

/** Open the stream; on loss, try again after 1, 2, 4, 8, then every 10 seconds, for a minute. */
export function startStream(delay = 1000): void {
	stopStream();
	const ctl = new AbortController();
	controller = ctl;
	void (async () => {
		try {
			const t = token();
			if (!t) return revoke();
			const res = await fetch("/api/events", { headers: { Authorization: `Bearer ${t}` }, signal: ctl.signal });
			if (res.status === 401) return revoke();
			if (!res.ok || !res.body) throw new Error(String(res.status));
			heard();
			const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
			let buffer = "";
			for (;;) {
				const { value, done } = await reader.read();
				if (done) break;
				heard();
				buffer += value;
				let at: number;
				while ((at = buffer.indexOf("\n\n")) >= 0) {
					const block = buffer.slice(0, at);
					buffer = buffer.slice(at + 2);
					const event = /^event: (.*)$/m.exec(block)?.[1];
					const data = /^data: (.*)$/m.exec(block)?.[1];
					if (event === "hello") {
						lostSince = undefined;
						delay = 1000;
						connection.set("live");
						lastLive.set(undefined);
						dataVersion.set(dataVersion.get() + 1);
					} else if (event === "change") dataVersion.set(dataVersion.get() + 1);
					else if (event === "bye") {
						lastLive.set(new Date());
						endReason.set(data ? ((JSON.parse(data) as { reason?: string }).reason ?? undefined) : undefined);
						connection.set("ended");
						stopStream();
						return;
					}
				}
			}
			throw new Error("stream closed");
		} catch {
			if (ctl.signal.aborted && controller !== ctl) return;
			if (connection.get() === "live") lastLive.set(new Date());
			lostSince ??= Date.now();
			if (Date.now() - lostSince > GIVE_UP_MS) {
				connection.set("disconnected");
				return;
			}
			connection.set("reconnecting");
			retryTimer = setTimeout(() => startStream(Math.min(delay * 2, 10_000)), delay);
		}
	})();
}

/** "Try again" after the page gave up or opencode ended. */
export function reconnect(): void {
	lostSince = undefined;
	endReason.set(undefined);
	connection.set("connecting");
	startStream();
}
