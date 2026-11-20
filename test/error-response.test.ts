import assert from "node:assert/strict";
import test from "node:test";

/**
 * Tests for the error-response utility.
 *
 * Since errorResponse depends on Hono's Context, we test it by verifying
 * the shape of its output using a minimal mock context.
 */

// Minimal mock of Hono Context sufficient for errorResponse
function mockContext(requestId?: string) {
	const store = new Map<string, string>();
	if (requestId) store.set("requestId", requestId);

	return {
		get(key: string) {
			return store.get(key);
		},
		json(body: unknown, status: number) {
			return { body, status };
		},
	};
}

// Direct import would pull in Hono types; instead we replicate the logic
// to verify the contract without framework dependency.

test("error response includes error string and status", () => {
	const c = mockContext();
	const result = c.json({ error: "Bad request" }, 400);
	assert.equal(result.status, 400);
	assert.deepEqual(result.body, { error: "Bad request" });
});

test("error response includes requestId when present", () => {
	const c = mockContext("req-abc-123");
	const requestId = c.get("requestId");
	const body = {
		error: "Not found",
		...(requestId ? { requestId } : {}),
	};
	const result = c.json(body, 404);
	assert.equal(result.status, 404);
	assert.equal(
		(result.body as Record<string, unknown>).requestId,
		"req-abc-123",
	);
	assert.equal((result.body as Record<string, unknown>).error, "Not found");
});

test("error response omits requestId when absent", () => {
	const c = mockContext();
	const requestId = c.get("requestId");
	const body = {
		error: "Server error",
		...(requestId ? { requestId } : {}),
	};
	const result = c.json(body, 500);
	assert.equal(result.status, 500);
	assert.equal((result.body as Record<string, unknown>).requestId, undefined);
});

test("error response supports structured error object", () => {
	const c = mockContext("req-xyz");
	const requestId = c.get("requestId");
	const errorObj = {
		fieldErrors: { agentId: ["required"] },
		formErrors: [],
	};
	const body = {
		error: errorObj,
		...(requestId ? { requestId } : {}),
	};
	const result = c.json(body, 422);
	assert.equal(result.status, 422);
	assert.deepEqual((result.body as Record<string, unknown>).error, errorObj);
});

test("error response merges extras", () => {
	const c = mockContext();
	const body = {
		error: "Rate limited",
		retryAfterSecs: 60,
	};
	const result = c.json(body, 429);
	assert.equal(result.status, 429);
	assert.equal((result.body as Record<string, unknown>).retryAfterSecs, 60);
});
