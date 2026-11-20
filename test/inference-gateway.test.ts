import assert from "node:assert/strict";
import test from "node:test";
import { parseTokenUsage } from "../src/inference-token-usage.js";

test("parseTokenUsage: extracts OpenAI usage block", () => {
	const body = JSON.stringify({
		id: "cmpl-1",
		choices: [{ message: { content: "hi" } }],
		usage: { prompt_tokens: 10, completion_tokens: 20, total_tokens: 30 },
	});
	const usage = parseTokenUsage(body);
	assert.ok(usage);
	assert.equal(usage.total_tokens, 30);
});

test("parseTokenUsage: returns null without usage", () => {
	assert.equal(parseTokenUsage('{"choices":[]}'), null);
});
