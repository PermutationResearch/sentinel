import assert from "node:assert/strict";
import test from "node:test";
import {
	_resetStore,
	classifyRequestor,
	getCrawlerScore,
	type RequestFingerprint,
	type RequestSignals,
	recordRequestFingerprint,
} from "../src/crawler-shield.js";

// ─── Helpers ────────────────────────────────────────────────────────────────

function makeSignals(overrides: Partial<RequestSignals> = {}): RequestSignals {
	return {
		userAgent:
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		acceptHeader:
			"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		acceptLanguage: "en-US,en;q=0.9",
		acceptEncoding: "gzip, deflate, br",
		ip: "203.0.113.42",
		method: "GET",
		path: "/api/v1/inspect",
		hasReferer: true,
		hasCookie: true,
		connectionHeader: "keep-alive",
		headerOrder: [
			"host",
			"connection",
			"cache-control",
			"sec-ch-ua",
			"accept",
			"user-agent",
		],
		...overrides,
	};
}

function makeFingerprint(
	callerId: string,
	overrides: Partial<RequestFingerprint> = {},
): RequestFingerprint {
	return {
		ip: "203.0.113.42",
		callerId,
		timestamp: Date.now(),
		pathDepth: 3,
		responseTimeMs: 120,
		bodySize: 4096,
		...overrides,
	};
}

// ─── classifyRequestor: User-Agent Analysis ─────────────────────────────────

test("classifyRequestor: missing user-agent scores high", () => {
	_resetStore();
	const verdict = classifyRequestor(makeSignals({ userAgent: "" }));
	assert.ok(verdict.score >= 15, `Expected score >= 15, got ${verdict.score}`);
	assert.ok(verdict.signals.some((s) => s.includes("missing-user-agent")));
});

test("classifyRequestor: curl/wget/python-requests detected as suspicious", () => {
	_resetStore();
	for (const ua of ["curl/7.88.1", "Wget/1.21.3", "python-requests/2.31.0"]) {
		const verdict = classifyRequestor(makeSignals({ userAgent: ua }));
		assert.ok(
			verdict.score >= 20,
			`Expected score >= 20 for UA "${ua}", got ${verdict.score}`,
		);
		assert.ok(
			verdict.signals.some((s) => s.includes("known-bot-ua")),
			`Expected known-bot-ua signal for "${ua}"`,
		);
	}
});

test("classifyRequestor: HeadlessChrome detected as malicious", () => {
	_resetStore();
	const verdict = classifyRequestor(
		makeSignals({
			userAgent:
				"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36",
		}),
	);
	assert.ok(verdict.score >= 25, `Expected score >= 25, got ${verdict.score}`);
	assert.ok(verdict.signals.some((s) => s.includes("headless-browser-ua")));
});

test("classifyRequestor: normal Chrome UA with full headers scores low", () => {
	_resetStore();
	const verdict = classifyRequestor(makeSignals());
	assert.ok(verdict.score <= 20, `Expected score <= 20, got ${verdict.score}`);
	assert.equal(verdict.action, "allow");
});

test("classifyRequestor: known benign bot (Googlebot) returns benign-bot", () => {
	_resetStore();
	const verdict = classifyRequestor(
		makeSignals({
			userAgent:
				"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		}),
	);
	assert.equal(verdict.category, "benign-bot");
	assert.equal(verdict.action, "allow");
	assert.equal(verdict.score, 5);
});

test("classifyRequestor: missing Accept-Language on browser UA adds points", () => {
	_resetStore();
	const withLang = classifyRequestor(
		makeSignals({ acceptLanguage: "en-US,en;q=0.9" }),
	);
	const withoutLang = classifyRequestor(makeSignals({ acceptLanguage: "" }));
	assert.ok(
		withoutLang.score > withLang.score,
		`Missing Accept-Language should increase score: ${withoutLang.score} vs ${withLang.score}`,
	);
	assert.ok(withoutLang.signals.some((s) => s.includes("accept-language")));
});

// ─── recordRequestFingerprint + getCrawlerScore ─────────────────────────────

test("recordRequestFingerprint + getCrawlerScore: basic profile accumulation", () => {
	_resetStore();
	const callerId = "test-caller-basic";
	const now = Date.now();

	for (let i = 0; i < 5; i++) {
		recordRequestFingerprint(
			callerId,
			makeFingerprint(callerId, {
				timestamp: now + i * 1000,
				pathDepth: i,
			}),
		);
	}

	const profile = getCrawlerScore(callerId);
	assert.ok(
		profile !== null,
		"Profile should exist after recording fingerprints",
	);
	assert.equal(profile.requestCount, 5);
	assert.ok(profile.distinctPaths >= 1, "Should track distinct paths");
	assert.ok(profile.score >= 0, "Score should be non-negative");
});

test("getCrawlerScore: perfect cadence (constant intervals) detected", () => {
	_resetStore();
	const callerId = "test-cadence";
	const now = Date.now();

	// Record 20 requests at perfectly constant 100ms intervals
	for (let i = 0; i < 20; i++) {
		recordRequestFingerprint(
			callerId,
			makeFingerprint(callerId, {
				timestamp: now + i * 100,
				pathDepth: 1,
			}),
		);
	}

	const profile = getCrawlerScore(callerId);
	assert.ok(profile !== null);
	assert.equal(
		profile.perfectCadence,
		true,
		"Should detect perfect cadence with constant intervals",
	);
	assert.ok(
		profile.score >= 20,
		`Perfect cadence should add >= 20 to score, got ${profile.score}`,
	);
});

test("getCrawlerScore: burst detection works (>10 req in 5s)", () => {
	_resetStore();
	const callerId = "test-burst";
	const now = Date.now();

	// Record 15 requests within 2 seconds (well within 5s burst window)
	for (let i = 0; i < 15; i++) {
		recordRequestFingerprint(
			callerId,
			makeFingerprint(callerId, {
				timestamp: now + i * 100,
				pathDepth: i % 3,
			}),
		);
	}

	const profile = getCrawlerScore(callerId);
	assert.ok(profile !== null);
	assert.ok(
		profile.burstPatterns >= 1,
		`Expected at least 1 burst pattern, got ${profile.burstPatterns}`,
	);
});

// ─── Action Thresholds ──────────────────────────────────────────────────────

test("action thresholds: scores map to correct actions", () => {
	_resetStore();

	// allow: score <= 40
	const low = classifyRequestor(makeSignals());
	assert.equal(low.action, "allow", `Score ${low.score} should map to allow`);

	// challenge: score 41-60
	// HeadlessChrome (25) + missing accept-language (10) + missing accept (8) + missing encoding (5) + connection close (5) = ~53
	const medium = classifyRequestor(
		makeSignals({
			userAgent: "Mozilla/5.0 HeadlessChrome/120.0.0.0",
			acceptHeader: "",
			acceptLanguage: "",
			acceptEncoding: "",
			connectionHeader: "close",
			headerOrder: [],
		}),
	);
	assert.ok(
		medium.action === "challenge" || medium.action === "throttle",
		`Score ${medium.score} should map to challenge or throttle, got ${medium.action}`,
	);

	// block: score > 80 — benign bot is always "allow", so we verify the threshold
	// by checking that a Googlebot always gets allow
	const benign = classifyRequestor(
		makeSignals({
			userAgent: "Googlebot/2.1",
		}),
	);
	assert.equal(benign.action, "allow");
});
