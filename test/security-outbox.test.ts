import assert from "node:assert/strict";
import test from "node:test";
import { signSecurityOutboxWebhook } from "../src/security-outbox.js";

test("security outbox webhook signature binds timestamp and exact raw body", () => {
	const secret = "0123456789abcdef0123456789abcdef";
	const body = '{"id":"evt_1"}';
	assert.equal(
		signSecurityOutboxWebhook(body, "1784318400", secret),
		"v1=0f1431e07508de7db112b6ccb39c09ec62cbd16856e5fe2a69604ca9ff146bca",
	);
	assert.notEqual(
		signSecurityOutboxWebhook(`${body} `, "1784318400", secret),
		signSecurityOutboxWebhook(body, "1784318400", secret),
	);
	assert.notEqual(
		signSecurityOutboxWebhook(body, "1784318401", secret),
		signSecurityOutboxWebhook(body, "1784318400", secret),
	);
});

test("security outbox webhook signing rejects weak secrets and invalid timestamps", () => {
	assert.throws(
		() => signSecurityOutboxWebhook("{}", "1784318400", "too-short"),
		/at least 32 characters/,
	);
	assert.throws(
		() =>
			signSecurityOutboxWebhook(
				"{}",
				"not-a-timestamp",
				"0123456789abcdef0123456789abcdef",
			),
		/timestamp is invalid/,
	);
});
