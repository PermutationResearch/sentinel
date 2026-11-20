import assert from "node:assert/strict";
import test from "node:test";
import {
	parseErc8004AgentId,
	parseSummaryClientAddresses,
} from "../src/erc8004-read.js";

test("parseErc8004AgentId accepts decimal uint256 string", () => {
	assert.equal(parseErc8004AgentId("0"), 0n);
	assert.equal(parseErc8004AgentId("42"), 42n);
	assert.equal(parseErc8004AgentId("  99  "), 99n);
});

test("parseErc8004AgentId rejects empty and non-decimal", () => {
	assert.throws(() => parseErc8004AgentId(""), /required/);
	assert.throws(() => parseErc8004AgentId("0x1"), /decimal/);
	assert.throws(() => parseErc8004AgentId("1a"), /decimal/);
});

test("parseSummaryClientAddresses parses comma list", () => {
	assert.equal(parseSummaryClientAddresses(undefined), null);
	assert.equal(parseSummaryClientAddresses(""), null);
	const list = parseSummaryClientAddresses(
		"0x0000000000000000000000000000000000000001, 0x0000000000000000000000000000000000000002",
	);
	assert.ok(list);
	assert.equal(list?.length, 2);
});
