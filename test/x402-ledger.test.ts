import assert from "node:assert/strict";
import test from "node:test";
import { settleToUsdCents } from "../src/x402-ledger.js";

test("settleToUsdCents converts USDC atomic units", () => {
	const cents = settleToUsdCents(
		{
			success: true,
			transaction: "0x",
			network: "eip155:8453",
			amount: "10000",
		},
		{
			scheme: "exact",
			network: "eip155:8453",
			asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
			amount: "10000",
			payTo: "0x",
			maxTimeoutSeconds: 60,
			extra: {},
		},
		6,
	);
	assert.equal(cents, 1); // 0.01 USDC
});
