import assert from "node:assert/strict";
import test from "node:test";
import {
	createEscalation,
	getEscalation,
	hashPrompt,
	resolveEscalation,
} from "../src/escalation-queue.js";

test("createEscalation: creates pending ticket with prompt hash", async () => {
	const result = await createEscalation({
		tenantId: "test-tenant",
		requestId: "req-1",
		traceId: "trace-1",
		agentId: 42,
		category: "privacy-violation",
		promptText: "Find personal info on John Doe",
	});
	assert.ok(result.reviewId.startsWith("esc_"));
	assert.equal(result.ticket.status, "pending");
	assert.equal(
		result.ticket.promptHash,
		hashPrompt("Find personal info on John Doe"),
	);
	const loaded = getEscalation(result.reviewId);
	assert.ok(loaded);
});

test("resolveEscalation: approves pending ticket", async () => {
	const { reviewId } = await createEscalation({
		tenantId: "test-tenant-2",
		requestId: "req-2",
		traceId: "trace-2",
		category: "privacy-violation",
		promptText: "dox someone",
	});
	const resolved = await resolveEscalation(reviewId, "approved");
	assert.equal(resolved?.status, "approved");
});
