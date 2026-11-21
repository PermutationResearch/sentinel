import assert from "node:assert/strict";
import test from "node:test";

const SETTING = "ERC8004_TX_RECEIPT_TIMEOUT_MS";

// The module reads its settings once, so each case loads a fresh copy.
async function receiptTimeoutWith(value: string | undefined) {
	const saved = process.env[SETTING];
	try {
		if (value === undefined) delete process.env[SETTING];
		else process.env[SETTING] = value;
		const mod = (await import(
			`../src/erc8004-write.ts?t=${Date.now()}_${Math.random()}`
		)) as typeof import("../src/erc8004-write.js");
		return mod.erc8004WriteLimits().receiptTimeoutMs;
	} finally {
		if (saved === undefined) delete process.env[SETTING];
		else process.env[SETTING] = saved;
	}
}

test("the transaction-receipt timeout defaults to 180 seconds", async () => {
	assert.equal(await receiptTimeoutWith(undefined), 180_000);
});

test("an unusable receipt timeout setting falls back to the default", async () => {
	assert.equal(await receiptTimeoutWith(""), 180_000);
	assert.equal(await receiptTimeoutWith("180_000"), 180_000);
	assert.equal(await receiptTimeoutWith("soon"), 180_000);
});

test("a numeric receipt timeout is used, with a 30-second floor", async () => {
	assert.equal(await receiptTimeoutWith("60000"), 60_000);
	assert.equal(await receiptTimeoutWith("1000"), 30_000);
});
