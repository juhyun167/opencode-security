// How often a failed model request of the planner or a worker is tried again before the run pauses
// (docs/DESIGN.md §12). opencode's own policy retries up to ten times and waits as long as the
// provider asks, up to 15 minutes each; a review should instead stop soon and say why.

/** Retries after the first failure; the next failure ends the session, and the run pauses. */
export const MODEL_RETRIES = 3;
/** Upper bound for the wait before one retry, whatever the provider asked for. */
export const RETRY_DELAY_MAX_MS = 30_000;

export type RetryDecision = { retry: false } | { retry: true; delay: number };

/**
 * The decision for one failed request. `attempt` is the number of the attempt that would come next
 * (2 after the first failure), `current` is what opencode decided. Any HTTP error is retried, also
 * one opencode would give up on at once; failures without an HTTP status keep opencode's decision.
 */
export function retryDecision(attempt: number, error: { status?: number }, current: RetryDecision): RetryDecision {
	const retried = Math.max(0, attempt - 2);
	if (retried >= MODEL_RETRIES) return { retry: false };
	if (current.retry) return { retry: true, delay: Math.min(Math.max(0, current.delay), RETRY_DELAY_MAX_MS) };
	if (error.status !== undefined) return { retry: true, delay: Math.min(2000 * 2 ** retried, RETRY_DELAY_MAX_MS) };
	return current;
}
