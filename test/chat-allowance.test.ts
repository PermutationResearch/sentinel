import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createChatAllowance } from "../src/chat-allowance.js";

test("allowances with different names count apart, so searching never uses up prompts", async () => {
	const user = `user-${randomUUID()}`;
	const prompts = createChatAllowance({ limit: 1, windowMs: 60_000 });
	const searches = createChatAllowance({
		limit: 1,
		windowMs: 60_000,
		name: "chatsearch",
	});
	assert.equal((await searches.consume(user)).allowed, true);
	assert.equal(
		(await prompts.consume(user)).allowed,
		true,
		"the prompt is still there after a search",
	);
	assert.equal(
		(await searches.consume(user)).allowed,
		false,
		"each allowance keeps its own limit",
	);
});
