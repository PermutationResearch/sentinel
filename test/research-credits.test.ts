import assert from "node:assert/strict";
import test from "node:test";
import { memoryResearchCreditStore } from "../src/research-credits.js";

// The memory ledger. The PostgreSQL ledger keeps the same rules; it is checked
// against a real database by scripts/verify-research-credits-postgres.ts.

test("a purchase is credited once per payment reference", async () => {
	const credits = memoryResearchCreditStore();
	const first = await credits.purchase("u1", 5_000_000, "cs_1");
	const again = await credits.purchase("u1", 5_000_000, "cs_1");
	assert.equal(first.applied, true);
	assert.equal(again.applied, false, "a repeated notice must not credit again");
	assert.equal((await credits.balance("u1")).balanceMicros, 5_000_000);
	assert.equal((await credits.history("u1", 10)).length, 1);
});

test("a hold is refused when too little is available, and nothing is held", async () => {
	const credits = memoryResearchCreditStore();
	await credits.purchase("u1", 200_000, "cs_1");
	const hold = await credits.hold("u1", 250_000);
	assert.equal(hold.ok, false);
	assert.deepEqual(await credits.balance("u1"), {
		balanceMicros: 200_000,
		heldMicros: 0,
		availableMicros: 200_000,
	});
});

test("settling replaces the hold with the call's charge, once", async () => {
	const credits = memoryResearchCreditStore();
	await credits.purchase("u1", 1_000_000, "cs_1");
	const hold = await credits.hold("u1", 250_000);
	assert.ok(hold.ok);
	assert.equal((await credits.balance("u1")).availableMicros, 750_000);
	await credits.settle("u1", hold.holdId, 6_000, { model: "m" });
	await credits.settle("u1", hold.holdId, 6_000, { model: "m" });
	assert.deepEqual(await credits.balance("u1"), {
		balanceMicros: 994_000,
		heldMicros: 0,
		availableMicros: 994_000,
	});
	const [charge] = await credits.history("u1", 1);
	assert.equal(charge.kind, "charge");
	assert.equal(charge.amountMicros, -6_000);
	assert.deepEqual(charge.detail, { model: "m" });
});

test("a released hold gives its money back without a charge", async () => {
	const credits = memoryResearchCreditStore();
	await credits.purchase("u1", 1_000_000, "cs_1");
	const hold = await credits.hold("u1", 250_000);
	assert.ok(hold.ok);
	await credits.release("u1", hold.holdId);
	assert.equal((await credits.balance("u1")).availableMicros, 1_000_000);
	assert.equal((await credits.history("u1", 10)).length, 1);
});

test("an expired hold stops counting against the balance", async () => {
	let now = 1_000;
	const credits = memoryResearchCreditStore({
		holdTtlMs: 60_000,
		now: () => now,
	});
	await credits.purchase("u1", 300_000, "cs_1");
	assert.ok((await credits.hold("u1", 250_000)).ok);
	assert.equal((await credits.hold("u1", 250_000)).ok, false);
	now += 60_000;
	assert.equal((await credits.balance("u1")).heldMicros, 0);
	assert.ok((await credits.hold("u1", 250_000)).ok);
});

test("a charge above its hold is taken in full, and blocks new holds until a top-up", async () => {
	const credits = memoryResearchCreditStore();
	await credits.purchase("u1", 300_000, "cs_1");
	const hold = await credits.hold("u1", 250_000);
	assert.ok(hold.ok);
	const after = await credits.settle("u1", hold.holdId, 500_000);
	assert.equal(after.balanceMicros, -200_000);
	assert.equal((await credits.hold("u1", 1)).ok, false);
	await credits.purchase("u1", 5_000_000, "cs_2");
	assert.equal((await credits.balance("u1")).balanceMicros, 4_800_000);
	assert.ok((await credits.hold("u1", 250_000)).ok);
});

test("an account's history is its own rows, newest first", async () => {
	const credits = memoryResearchCreditStore();
	await credits.purchase("u1", 1_000_000, "cs_1");
	await credits.purchase("u2", 2_000_000, "cs_2");
	const hold = await credits.hold("u1", 250_000);
	assert.ok(hold.ok);
	await credits.settle("u1", hold.holdId, 10);
	const rows = await credits.history("u1", 10);
	assert.deepEqual(
		rows.map((row) => [row.kind, row.amountMicros, row.userId]),
		[
			["charge", -10, "u1"],
			["purchase", 1_000_000, "u1"],
		],
	);
	assert.equal((await credits.history("u1", 1)).length, 1);
	assert.equal((await credits.history("u1", 0)).length, 0);
});

test("amounts must be whole micro-dollars", async () => {
	const credits = memoryResearchCreditStore();
	await assert.rejects(credits.purchase("u1", 0, "cs_1"));
	await assert.rejects(credits.purchase("u1", 1.5, "cs_1"));
	await assert.rejects(credits.hold("u1", -1));
	await assert.rejects(credits.settle("u1", "hold_x", -5));
	await assert.rejects(credits.purchase("u1", 10, ""));
});
