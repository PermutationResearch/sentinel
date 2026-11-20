import assert from "node:assert/strict";
import test from "node:test";

import { createProxyTiming } from "../src/proxy-timing.js";

test("proxy timing records ordered stage durations and header value", () => {
	const originalNow = Date.now;
	const ticks = [1003, 1010, 1011];
	Date.now = () => ticks.shift() ?? 1011;
	try {
		const timing = createProxyTiming(1000);
		timing.mark("routePolicyMs");
		timing.mark("inspectionMs");
		timing.mark("upstreamMs");

		assert.deepEqual(timing.snapshot(), {
			routePolicyMs: 3,
			inspectionMs: 7,
			upstreamMs: 1,
		});
		assert.equal(
			timing.headerValue(),
			"routePolicyMs:3,inspectionMs:7,upstreamMs:1",
		);
	} finally {
		Date.now = originalNow;
	}
});
