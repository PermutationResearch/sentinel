import assert from "node:assert/strict";
import test from "node:test";
import { boundedDirectSecurityScore } from "../src/agent-credit-security.js";

test("credit security policy never consumes a direct score outside -100..100", () => {
	assert.equal(boundedDirectSecurityScore(-8_500n, 0), -100);
	assert.equal(boundedDirectSecurityScore(8_500n, 0), 100);
	assert.equal(boundedDirectSecurityScore(-7_500n, 2), -75);
	assert.equal(boundedDirectSecurityScore(4_250n, 2), 42.5);
});
