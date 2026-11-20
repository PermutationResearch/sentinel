import assert from "node:assert/strict";
import test from "node:test";

test("auth lockout: repeated bad verify tokens trigger 429", {
	concurrency: false,
}, async () => {
	const prevMax = process.env.AUTH_FAILURE_MAX;
	const prevLock = process.env.AUTH_LOCKOUT_ENABLED;
	const prevTrust = process.env.TRUST_PROXY;
	process.env.AUTH_FAILURE_MAX = "3";
	process.env.AUTH_LOCKOUT_ENABLED = "true";
	process.env.TRUST_PROXY = "true";

	const { app } = await import("../src/index.js");
	const ipHdr = { "cf-connecting-ip": "203.0.113.91" };

	try {
		const url = "http://lockout-test/auth/verify?token=not-a-real-token";
		for (let i = 0; i < 3; i++) {
			const res = await app.request(url, { headers: ipHdr });
			assert.equal(res.status, 404, `attempt ${i + 1} expected 404`);
		}

		const blocked = await app.request(url, { headers: ipHdr });
		assert.equal(blocked.status, 429);
		const body = (await blocked.json()) as { retryAfterSecs?: number };
		assert.ok(body.retryAfterSecs && body.retryAfterSecs > 0);
	} finally {
		const { authLockoutClear } = await import("../src/auth-lockout.js");
		await authLockoutClear("203.0.113.91");
		if (prevMax === undefined) delete process.env.AUTH_FAILURE_MAX;
		else process.env.AUTH_FAILURE_MAX = prevMax;
		if (prevLock === undefined) delete process.env.AUTH_LOCKOUT_ENABLED;
		else process.env.AUTH_LOCKOUT_ENABLED = prevLock;
		if (prevTrust === undefined) delete process.env.TRUST_PROXY;
		else process.env.TRUST_PROXY = prevTrust;
	}
});
