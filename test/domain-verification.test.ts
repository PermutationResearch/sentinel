/**
 * Unit tests for probe domain-ownership verification (pure logic).
 * Network paths (DNS TXT / well-known fetch) are not exercised here.
 */

import assert from "node:assert/strict";
import test from "node:test";

process.env.DEV_MODE = "true";
process.env.PROBE_VERIFICATION_SECRET = "test-secret-fixed";

const {
	normalizeDomain,
	expectedVerificationToken,
	verificationInstructions,
	isDevBypassDomain,
	verifyDomainOwnership,
	WELL_KNOWN_PATH,
	DNS_CHALLENGE_PREFIX,
} = await import("../src/probe/domain-verification.js");

test("normalizeDomain: strips scheme, path, www, trailing dots, lowercases", () => {
	assert.equal(
		normalizeDomain("https://API.Example.com/v1/docs"),
		"api.example.com",
	);
	assert.equal(normalizeDomain("www.example.com"), "example.com");
	assert.equal(normalizeDomain("example.com."), "example.com");
	assert.equal(normalizeDomain("  Example.COM  "), "example.com");
	assert.equal(normalizeDomain("example.com/path"), "example.com");
});

test("expectedVerificationToken: deterministic and prefixed", () => {
	const a = expectedVerificationToken("owner-1", "example.com");
	const b = expectedVerificationToken("owner-1", "example.com");
	assert.equal(a, b);
	assert.ok(a.startsWith("sentinel-verify-"));
	assert.equal(a.length, "sentinel-verify-".length + 40);
});

test("expectedVerificationToken: URL and bare host normalize to same token", () => {
	assert.equal(
		expectedVerificationToken("owner-1", "https://www.example.com/docs"),
		expectedVerificationToken("owner-1", "example.com"),
	);
});

test("expectedVerificationToken: differs by owner", () => {
	assert.notEqual(
		expectedVerificationToken("owner-1", "example.com"),
		expectedVerificationToken("owner-2", "example.com"),
	);
});

test("expectedVerificationToken: differs by domain", () => {
	assert.notEqual(
		expectedVerificationToken("owner-1", "example.com"),
		expectedVerificationToken("owner-1", "evil.com"),
	);
});

test("verificationInstructions: shape matches DNS + well-known constants", () => {
	const i = verificationInstructions("owner-1", "https://example.com/x");
	assert.equal(i.domain, "example.com");
	assert.equal(i.token, expectedVerificationToken("owner-1", "example.com"));
	assert.equal(i.methods.dns.type, "TXT");
	assert.equal(i.methods.dns.host, `${DNS_CHALLENGE_PREFIX}.example.com`);
	assert.equal(i.methods.dns.value, i.token);
	assert.equal(
		i.methods.wellKnown.url,
		`https://example.com${WELL_KNOWN_PATH}`,
	);
	assert.equal(i.methods.wellKnown.content, i.token);
});

test("isDevBypassDomain: localhost and private ranges bypass in DEV_MODE", () => {
	assert.equal(isDevBypassDomain("localhost"), true);
	assert.equal(isDevBypassDomain("api.localhost"), true);
	assert.equal(isDevBypassDomain("127.0.0.1"), true);
	assert.equal(isDevBypassDomain("192.168.1.10"), true);
	assert.equal(isDevBypassDomain("10.0.0.5"), true);
	assert.equal(isDevBypassDomain("172.16.4.1"), true);
	assert.equal(isDevBypassDomain("example.com"), false);
});

test("verifyDomainOwnership: dev-bypass short-circuits without network", async () => {
	const r = await verifyDomainOwnership(
		"owner-1",
		"http://localhost:3000/docs",
	);
	assert.equal(r.verified, true);
	assert.equal(r.method, "dev-bypass");
	assert.equal(r.domain, "localhost");
	assert.deepEqual(r.checked, { dns: false, wellKnown: false });
});
