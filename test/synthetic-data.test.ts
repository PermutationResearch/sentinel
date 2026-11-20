import assert from "node:assert/strict";
import test from "node:test";
import { generateSyntheticDataset } from "../src/synthetic-data.js";

test("generateSyntheticDataset: produces requested count", () => {
	const result = generateSyntheticDataset({
		category: "harassment",
		count: 10,
		seed: 42,
	});
	assert.equal(result.count, 10);
	assert.equal(result.records.length, 10);
	assert.ok(result.records.every((r) => r.label === "positive"));
});

test("generateSyntheticDataset: includes benign counter-examples", () => {
	const result = generateSyntheticDataset({
		category: "prompt-injection",
		count: 10,
		includeBenignRatio: 0.3,
		seed: 99,
	});
	const benign = result.records.filter((r) => r.category === "benign");
	assert.ok(benign.length >= 2);
	assert.ok(result.jsonl.includes('"role":"user"'));
});

test("generateSyntheticDataset: same seed reproduces records and JSONL", () => {
	const first = generateSyntheticDataset({
		category: "social-engineering",
		count: 12,
		includeBenignRatio: 0.25,
		seed: 1234,
	});
	const second = generateSyntheticDataset({
		category: "social-engineering",
		count: 12,
		includeBenignRatio: 0.25,
		seed: 1234,
	});

	assert.deepEqual(second.records, first.records);
	assert.equal(second.jsonl, first.jsonl);
});
