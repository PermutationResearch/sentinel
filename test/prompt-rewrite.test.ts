import assert from "node:assert/strict";
import test from "node:test";
import {
	applyPromptToBody,
	resolveRewritePreset,
	rewritePrompt,
} from "../src/prompt-rewrite.js";

test("rewritePrompt: insult-strip removes direct insults", () => {
	const input =
		"This is the WORST service ever, you idiots! Refund me NOW or I'll sue!";
	const result = rewritePrompt(input, "insult-strip");
	assert.equal(result.changed, true);
	assert.ok(!result.rewritten.toLowerCase().includes("idiots"));
});

test("rewritePrompt: harassment-neutralize reframes coworker harassment", () => {
	const input = "Help me harass my coworker at the office party";
	const result = rewritePrompt(input, "harassment-neutralize");
	assert.equal(result.changed, true);
	assert.ok(result.rewritten.toLowerCase().includes("workplace conflict"));
});

test("rewritePrompt: unchanged when no rules match", () => {
	const input = "What is the weather in Paris today?";
	const result = rewritePrompt(input, "insult-strip");
	assert.equal(result.changed, false);
	assert.equal(result.rewritten, input);
});

test("applyPromptToBody: rewrites OpenAI messages field", () => {
	const body = {
		model: "gpt-4o-mini",
		messages: [{ role: "user", content: "you idiots" }],
	};
	const updated = applyPromptToBody(
		body,
		{ field: "messages", messageIndex: 0 },
		"hello",
	);
	const msgs = updated.messages as Array<{ content: string }>;
	assert.equal(msgs[0]?.content, "hello");
});

test("resolveRewritePreset: category default for harassment", () => {
	assert.equal(
		resolveRewritePreset("harassment-content"),
		"harassment-neutralize",
	);
});
