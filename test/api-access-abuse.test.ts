import assert from "node:assert/strict";
import test from "node:test";
import {
	_resetForTesting,
	type AccessEvent,
	analyzeAccessPattern,
	getAccessProfile,
	recordAccessEvent,
} from "../src/api-access-abuse.js";

// ─── Helpers ────────────────────────────────────────────────────────────────

function makeEvent(overrides: Partial<AccessEvent> = {}): AccessEvent {
	return {
		apiKey: "key-abc123",
		ip: "203.0.113.1",
		endpoint: "/api/v1/inspect",
		method: "GET",
		timestamp: Date.now(),
		...overrides,
	};
}

// ─── recordAccessEvent ──────────────────────────────────────────────────────

test("recordAccessEvent: accumulates events correctly", () => {
	_resetForTesting();
	const now = Date.now();

	recordAccessEvent(makeEvent({ apiKey: "key-accum", timestamp: now }));
	recordAccessEvent(makeEvent({ apiKey: "key-accum", timestamp: now + 1000 }));
	recordAccessEvent(makeEvent({ apiKey: "key-accum", timestamp: now + 2000 }));

	const profile = getAccessProfile("key-accum");
	assert.ok(profile !== null, "Profile should exist after recording events");
	assert.equal(profile.totalRequests, 3);
	assert.equal(profile.distinctIps, 1);
});

// ─── getAccessProfile ───────────────────────────────────────────────────────

test("getAccessProfile: returns null for unknown key", () => {
	_resetForTesting();
	const profile = getAccessProfile("nonexistent-key");
	assert.equal(profile, null);
});

// ─── analyzeAccessPattern: Clean Usage ──────────────────────────────────────

test("analyzeAccessPattern: clean single-IP usage returns low score", () => {
	_resetForTesting();
	const now = Date.now();

	for (let i = 0; i < 5; i++) {
		recordAccessEvent(
			makeEvent({
				apiKey: "key-clean",
				ip: "10.0.0.1",
				endpoint: "/api/v1/inspect",
				timestamp: now + i * 10_000,
			}),
		);
	}

	const result = analyzeAccessPattern("key-clean");
	assert.equal(result.action, "allow");
	assert.ok(
		result.riskScore <= 20,
		`Expected risk score <= 20, got ${result.riskScore}`,
	);
});

// ─── analyzeAccessPattern: Token Sharing ────────────────────────────────────

test("analyzeAccessPattern: token sharing (10+ IPs) detected", () => {
	_resetForTesting();
	const now = Date.now();

	// Record events from 12 distinct IPs within 1 hour
	for (let i = 0; i < 12; i++) {
		recordAccessEvent(
			makeEvent({
				apiKey: "key-shared",
				ip: `10.0.0.${i + 1}`,
				endpoint: "/api/v1/inspect",
				timestamp: now + i * 1000,
			}),
		);
	}

	const result = analyzeAccessPattern("key-shared");
	assert.ok(
		result.signals.some((s) => s.type === "token-sharing"),
		"Should detect token-sharing signal",
	);
	assert.ok(result.riskScore > 0, "Risk score should be elevated");
});

// ─── analyzeAccessPattern: Scope Violation ──────────────────────────────────

test("analyzeAccessPattern: scope violation (admin endpoint access) detected", () => {
	_resetForTesting();
	const now = Date.now();

	// Non-admin key accessing admin endpoints
	recordAccessEvent(
		makeEvent({
			apiKey: "user-key-123",
			endpoint: "/admin/settings",
			timestamp: now,
		}),
	);
	recordAccessEvent(
		makeEvent({
			apiKey: "user-key-123",
			endpoint: "/api/v1/inspect",
			timestamp: now + 1000,
		}),
	);

	const result = analyzeAccessPattern("user-key-123");
	assert.ok(
		result.signals.some((s) => s.type === "scope-violation"),
		"Should detect scope-violation for non-admin key accessing /admin/ endpoint",
	);
});

// ─── analyzeAccessPattern: Enumeration Attempt ──────────────────────────────

test("analyzeAccessPattern: enumeration attempt (many distinct endpoints, few repeats)", () => {
	_resetForTesting();
	const now = Date.now();

	// Record 15 requests to 15 different endpoints (ratio 1.0 > 0.8 threshold)
	for (let i = 0; i < 15; i++) {
		recordAccessEvent(
			makeEvent({
				apiKey: "key-enum",
				endpoint: `/api/v1/resource-${i}`,
				timestamp: now + i * 1000,
			}),
		);
	}

	const result = analyzeAccessPattern("key-enum");
	assert.ok(
		result.signals.some((s) => s.type === "enumeration-attempt"),
		"Should detect enumeration-attempt with high endpoint diversity",
	);
});

// ─── analyzeAccessPattern: Replay Attack ────────────────────────────────────

test("analyzeAccessPattern: replay attack (duplicate requestId)", () => {
	_resetForTesting();
	const now = Date.now();
	const duplicateId = "req-abc-123";

	recordAccessEvent(
		makeEvent({
			apiKey: "key-replay",
			requestId: duplicateId,
			timestamp: now,
		}),
	);
	recordAccessEvent(
		makeEvent({
			apiKey: "key-replay",
			requestId: duplicateId,
			timestamp: now + 1000,
		}),
	);
	recordAccessEvent(
		makeEvent({
			apiKey: "key-replay",
			requestId: "req-unique-1",
			timestamp: now + 2000,
		}),
	);

	const result = analyzeAccessPattern("key-replay");
	assert.ok(
		result.signals.some((s) => s.type === "replay-attack"),
		"Should detect replay-attack with duplicate request IDs",
	);
});

// ─── analyzeAccessPattern: Geographic Anomaly ───────────────────────────────

test("analyzeAccessPattern: geographic anomaly (3+ countries)", () => {
	_resetForTesting();
	const now = Date.now();

	// Record events from 3 different countries across continents
	const countries = ["US", "DE", "JP"];
	for (let i = 0; i < countries.length; i++) {
		recordAccessEvent(
			makeEvent({
				apiKey: "key-geo",
				ip: `10.0.${i}.1`,
				countryCode: countries[i],
				timestamp: now + i * 1000,
			}),
		);
	}

	const result = analyzeAccessPattern("key-geo");
	assert.ok(
		result.signals.some((s) => s.type === "geographic-anomaly"),
		"Should detect geographic-anomaly with 3+ countries across continents",
	);
});

// ─── Action Thresholds ──────────────────────────────────────────────────────

test("action thresholds: scores map to correct actions", () => {
	_resetForTesting();

	// allow: riskScore <= 20
	const allowResult = analyzeAccessPattern("nonexistent");
	assert.equal(allowResult.action, "allow");

	// flag: riskScore 21-50 -- trigger token sharing with 6+ IPs for ~20 score
	_resetForTesting();
	const now = Date.now();
	for (let i = 0; i < 8; i++) {
		recordAccessEvent(
			makeEvent({
				apiKey: "key-flag",
				ip: `10.0.0.${i + 1}`,
				endpoint: "/api/v1/inspect",
				timestamp: now + i * 1000,
			}),
		);
	}
	// Also add admin access for scope-violation
	recordAccessEvent(
		makeEvent({
			apiKey: "key-flag",
			ip: "10.0.0.1",
			endpoint: "/admin/users",
			timestamp: now + 9000,
		}),
	);

	const flagResult = analyzeAccessPattern("key-flag");
	assert.ok(
		flagResult.riskScore > 20,
		`Expected riskScore > 20 for flag, got ${flagResult.riskScore}`,
	);
});

// ─── _resetForTesting ───────────────────────────────────────────────────────

test("_resetForTesting: clears state", () => {
	_resetForTesting();
	recordAccessEvent(makeEvent({ apiKey: "key-reset-test" }));
	assert.ok(getAccessProfile("key-reset-test") !== null);

	_resetForTesting();
	assert.equal(
		getAccessProfile("key-reset-test"),
		null,
		"State should be cleared after reset",
	);
});
