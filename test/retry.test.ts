// Retries of a failed model request of the planner or a worker, before the run pauses.
import assert from "node:assert/strict";
import { test } from "node:test";
import { MODEL_RETRIES, RETRY_DELAY_MAX_MS, retryDecision } from "../src/engine/retry.ts";

test("a failed model request is retried three times, whatever the HTTP error, and never waits long", () => {
	assert.equal(MODEL_RETRIES, 3);
	// opencode numbers the attempt that would come next: 2 after the first failure.
	assert.deepEqual(retryDecision(2, { status: 429 }, { retry: true, delay: 1700 }), { retry: true, delay: 1700 });
	assert.deepEqual(retryDecision(4, { status: 502 }, { retry: true, delay: 8000 }), { retry: true, delay: 8000 });
	assert.deepEqual(retryDecision(5, { status: 502 }, { retry: true, delay: 10000 }), { retry: false }, "the fourth failure ends the session");
	// A provider that asks for a long wait: the retry comes soon anyway, and the pause follows.
	assert.deepEqual(retryDecision(2, { status: 429 }, { retry: true, delay: 900_000 }), { retry: true, delay: RETRY_DELAY_MAX_MS });
	// An HTTP error opencode would give up on at once is retried too.
	assert.deepEqual(retryDecision(2, { status: 400 }, { retry: false }), { retry: true, delay: 2000 });
	assert.deepEqual(retryDecision(4, { status: 401 }, { retry: false }), { retry: true, delay: 8000 });
	assert.deepEqual(retryDecision(5, { status: 401 }, { retry: false }), { retry: false });
	// Without an HTTP status (a cancelled request, a local failure) opencode's decision stands.
	assert.deepEqual(retryDecision(2, {}, { retry: false }), { retry: false });
	assert.deepEqual(retryDecision(2, {}, { retry: true, delay: 3000 }), { retry: true, delay: 3000 });
});
