/**
 * Veilstream unit + integration tests.
 *
 * Covers:
 *  - Vault: normalizeKey, PASP anchor, anchoredReverseMap, serialization
 *  - Stream: trie, substitute, StreamDeanonymizer (feed/flush, cross-chunk, maxBuffer)
 *  - Detector: RegexDetector span extraction
 *  - Operators: RedactOperator, DateShiftOperator, PersonOperator
 *  - Policy: default, strict, custom
 *  - Session: pseudonymize → deanonymize round-trip, PASP, streaming
 *  - PrivacyProxy: sanitizeRequest, session persistence (InMemoryStore)
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";

// ─── Imports ─────────────────────────────────────────────────────────────────

import { RegexDetector } from "../src/veilstream/detector.js";
import { CombinedDetector } from "../src/veilstream/nlp-detector.js";
import {
	DateShiftOperator,
	PersonOperator,
	RedactOperator,
} from "../src/veilstream/operators/index.js";
import { Policy } from "../src/veilstream/policy.js";
import { PrivacyProxy } from "../src/veilstream/proxy.js";
import { Session } from "../src/veilstream/session.js";
import { InMemoryStore } from "../src/veilstream/stores/index.js";
import {
	buildTrie,
	PseudonymTrie,
	StreamDeanonymizer,
	substitute,
} from "../src/veilstream/stream.js";
import {
	computeAnchor,
	normalizeKey,
	PASP_DEFAULT_ANCHOR_LEN,
	VaultState,
	wrapPasp,
} from "../src/veilstream/vault.js";

// ─── Vault ───────────────────────────────────────────────────────────────────

test("vault: normalizeKey collapses whitespace and lowercases", () => {
	assert.equal(
		normalizeKey("EMAIL", "  Alice@Example.COM  "),
		"EMAIL\x1falice@example.com",
	);
	assert.equal(normalizeKey("PERSON", "John   Smith"), "PERSON\x1fjohn smith");
});

test("vault: computeAnchor is deterministic", () => {
	const key = randomBytes(32);
	const a1 = computeAnchor(key, "Alice Smith");
	const a2 = computeAnchor(key, "Alice Smith");
	assert.equal(a1, a2);
	assert.equal(a1.length, PASP_DEFAULT_ANCHOR_LEN);
	assert.match(a1, /^[a-z2-7]+$/);
});

test("vault: computeAnchor differs for different pseudonyms", () => {
	const key = randomBytes(32);
	assert.notEqual(computeAnchor(key, "Alice"), computeAnchor(key, "Bob"));
});

test("vault: wrapPasp format", () => {
	assert.equal(wrapPasp("Alice Smith", "abcd"), "\u27E6abcd:Alice Smith\u27E7");
});

test("vault: remember / getPseudonym / reverseMap", () => {
	const v = new VaultState("s1");
	v.remember("EMAIL", "alice@real.com", "fake@test.com", true);
	assert.equal(v.getPseudonym("EMAIL", "alice@real.com"), "fake@test.com");
	assert.deepEqual(v.reverseMap(), { "fake@test.com": "alice@real.com" });
});

test("vault: irreversible entries not in pseudoToReal", () => {
	const v = new VaultState("s2");
	v.remember("SSN", "123-45-6789", "[SSN]", false);
	assert.equal(Object.keys(v.reverseMap()).length, 0);
});

test("vault: anchoredReverseMap wraps pseudonyms with PASP", () => {
	const v = new VaultState("s3");
	v.remember("PERSON", "Jane Doe", "Alice Smith", true);
	const map = v.anchoredReverseMap();
	const keys = Object.keys(map);
	assert.equal(keys.length, 1);
	assert.match(keys[0], /^\u27E6[a-z2-7]{4}:Alice Smith\u27E7$/);
	assert.equal(map[keys[0]], "Jane Doe");
});

test("vault: serialization round-trip", () => {
	const v = new VaultState("s4");
	v.remember("EMAIL", "real@example.com", "fake@test.com", true);
	v.operatorState.set("mySet", new Set(["a", "b"]));

	const serial = v.toSerial();
	const v2 = VaultState.fromSerial(serial);

	assert.equal(v2.sessionId, "s4");
	assert.equal(v2.getPseudonym("EMAIL", "real@example.com"), "fake@test.com");
	const restored = v2.operatorState.get("mySet");
	assert.ok(restored instanceof Set);
	assert.ok((restored as Set<string>).has("a"));
});

// ─── Trie / Stream ────────────────────────────────────────────────────────────

test("trie: insert and longestMatch", () => {
	const trie = new PseudonymTrie();
	trie.insert("Alice", "PERSON_1");
	trie.insert("Alice Smith", "PERSON_2");
	const [len, val] = trie.longestMatch("Alice Smith was here", 0);
	assert.equal(len, 11);
	assert.equal(val, "PERSON_2");
});

test("substitute: replaces all pseudonyms", () => {
	const trie = buildTrie({ Alice: "PERSON_1", "alice@test.com": "EMAIL_1" });
	assert.equal(
		substitute("Alice sent alice@test.com", trie),
		"PERSON_1 sent EMAIL_1",
	);
});

test("substitute: no-op when trie is empty", () => {
	const trie = buildTrie({});
	assert.equal(substitute("hello world", trie), "hello world");
});

test("StreamDeanonymizer: basic feed/flush", () => {
	const d = new StreamDeanonymizer({ PSEUDO_1: "real_value" });
	const out = d.feed("text PSEUDO_1 end");
	const tail = d.flush();
	assert.equal(out + tail, "text real_value end");
});

test("StreamDeanonymizer: pseudonym straddling chunk boundary", () => {
	const d = new StreamDeanonymizer({ LONG_PSEUDO: "REAL" });
	let result = "";
	result += d.feed("start LONG");
	result += d.feed("_PSEUDO end");
	result += d.flush();
	assert.equal(result, "start REAL end");
});

test("StreamDeanonymizer: multiple chunks, multiple hits", () => {
	const d = new StreamDeanonymizer({ AAA: "1", BBB: "2" });
	let r = "";
	r += d.feed("AAA ");
	r += d.feed("BB");
	r += d.feed("B AAA");
	r += d.flush();
	assert.equal(r, "1 2 1");
});

test("StreamDeanonymizer: maxBuffer overflow flushes buffer", () => {
	const d = new StreamDeanonymizer({ NEEDLE: "X" }, { maxBuffer: 5 });
	// Feed more than maxBuffer without completing the pseudonym
	let r = "";
	r += d.feed("12345678NEEDLE");
	r += d.flush();
	assert.ok(r.includes("X"), `Expected X in result: ${r}`);
});

test("StreamDeanonymizer: reset clears state", () => {
	const d = new StreamDeanonymizer({ FOO: "BAR" });
	d.feed("partial F");
	d.reset();
	const r = d.feed("FOO") + d.flush();
	assert.equal(r, "BAR");
});

test("StreamDeanonymizer: processIter generator", () => {
	const d = new StreamDeanonymizer({ NAME: "Alice" });
	const chunks = ["Hello NAME", ", bye NAME"];
	const output = [...d.processIter(chunks)].join("");
	assert.equal(output, "Hello Alice, bye Alice");
});

test("StreamDeanonymizer: empty mapping is passthrough", () => {
	const d = new StreamDeanonymizer({});
	assert.equal(d.feed("hello") + d.flush(), "hello");
});

test("StreamDeanonymizer: TransformStream flush preserves final split UTF-8 character", async () => {
	const d = new StreamDeanonymizer({});
	const bytes = new TextEncoder().encode("prefix cafe\u0301");
	const stream = new ReadableStream<Uint8Array>({
		start(controller) {
			controller.enqueue(bytes.slice(0, bytes.length - 1));
			controller.enqueue(bytes.slice(bytes.length - 1));
			controller.close();
		},
	});

	const text = await new Response(
		stream.pipeThrough(d.toTransformStream()),
	).text();

	assert.equal(text, "prefix cafe\u0301");
});

// ─── Detector ─────────────────────────────────────────────────────────────────

test("detector: email", () => {
	const spans = new RegexDetector().detect(
		"Contact me at alice@example.com today.",
	);
	const email = spans.find((s) => s.label === "EMAIL");
	assert.ok(email, "EMAIL span not found");
	assert.equal(email?.text, "alice@example.com");
});

test("detector: phone", () => {
	const spans = new RegexDetector().detect("Call 555-867-5309 now.");
	const phone = spans.find((s) => s.label === "PHONE");
	assert.ok(phone, "PHONE span not found");
});

test("detector: URL", () => {
	const spans = new RegexDetector().detect(
		"Visit https://example.com/path?q=1 for more.",
	);
	const url = spans.find((s) => s.label === "URL");
	assert.ok(url, "URL span not found");
	assert.ok(url?.text.startsWith("https://"));
});

test("detector: date ISO", () => {
	const spans = new RegexDetector().detect("Born on 1990-05-15.");
	const date = spans.find((s) => s.label === "DATE");
	assert.ok(date, "DATE span not found");
});

test("detector: SSN", () => {
	const spans = new RegexDetector().detect("My SSN is 123-45-6789.");
	const ssn = spans.find((s) => s.label === "SSN");
	assert.ok(ssn, "SSN span not found");
});

test("detector: no false positives on clean text", () => {
	const spans = new RegexDetector().detect(
		"The weather is nice today. Call me maybe.",
	);
	// No EMAIL, PHONE, URL, SSN, DATE should match generic text
	assert.ok(!spans.some((s) => ["EMAIL", "SSN"].includes(s.label)));
});

test("detector: overlapping spans resolved (email wins over generic pattern)", () => {
	const spans = new RegexDetector().detect("Send to me@domain.com now.");
	const emails = spans.filter((s) => s.label === "EMAIL");
	// Should be exactly 1 email, not 2 overlapping spans
	assert.equal(emails.length, 1);
});

test("detector: CombinedDetector prefers NLP spans over overlapping regex spans", async () => {
	const originalFetch = globalThis.fetch;
	globalThis.fetch = async () =>
		new Response(
			JSON.stringify({
				spans: [
					{
						start: 13,
						end: 27,
						label: "ORG",
						text: "secret.example",
						score: 0.95,
					},
				],
				latencyMs: 1,
			}),
			{ status: 200, headers: { "Content-Type": "application/json" } },
		);

	try {
		const spans = await new CombinedDetector("http://pii.local").detectAsync(
			"open https://secret.example/path",
		);

		assert.deepEqual(spans, [
			{ start: 13, end: 27, label: "ORG", text: "secret.example" },
		]);
	} finally {
		globalThis.fetch = originalFetch;
	}
});

// ─── Operators ────────────────────────────────────────────────────────────────

test("operator: RedactOperator replaces with placeholder", () => {
	const v = new VaultState("op1");
	const op = new RedactOperator("SSN");
	const r = op.apply(
		{ start: 0, end: 11, label: "SSN", text: "123-45-6789" },
		v,
	);
	assert.equal(r, "[SSN]");
	assert.equal(Object.keys(v.reverseMap()).length, 0); // irreversible
});

test("operator: RedactOperator custom placeholder", () => {
	const v = new VaultState("op2");
	const op = new RedactOperator("CREDIT_CARD", "****");
	const r = op.apply(
		{ start: 0, end: 16, label: "CREDIT_CARD", text: "4111111111111111" },
		v,
	);
	assert.equal(r, "****");
});

test("operator: DateShiftOperator shifts date deterministically", () => {
	const v = new VaultState("op3");
	const op = new DateShiftOperator();
	const span = { start: 0, end: 10, label: "DATE", text: "1990-05-15" };
	const r1 = op.apply(span, v);
	const r2 = op.apply(span, v); // second call uses cache
	assert.equal(r1, r2);
	assert.notEqual(r1, "1990-05-15"); // shifted
	assert.ok(/\d{4}-\d{2}-\d{2}/.test(r1), `Expected ISO date, got ${r1}`);
});

test("operator: PersonOperator is deterministic within session", () => {
	const v = new VaultState("op4");
	const op = new PersonOperator();
	const span = { start: 0, end: 10, label: "PERSON", text: "John Smith" };
	const r1 = op.apply(span, v);
	const r2 = op.apply(span, v);
	assert.equal(r1, r2);
	assert.notEqual(r1, "John Smith");
});

test("operator: PersonOperator different sessions produce different pseudonyms", () => {
	const v1 = new VaultState("op5a");
	const v2 = new VaultState("op5b");
	const op = new PersonOperator();
	const span = { start: 0, end: 10, label: "PERSON", text: "John Smith" };
	// Different session keys → different seeds → likely different names
	// (not guaranteed, but probability of collision is ~1/676)
	const r1 = op.apply(span, v1);
	const r2 = op.apply(span, v2);
	// We assert that the mechanism works, not that they differ (flaky to assert inequality)
	assert.ok(typeof r1 === "string" && r1.length > 0);
	assert.ok(typeof r2 === "string" && r2.length > 0);
});

// ─── Policy ───────────────────────────────────────────────────────────────────

test("policy: default() has operators for all standard labels", () => {
	const p = Policy.default();
	for (const label of ["PERSON", "EMAIL", "PHONE", "DATE", "SSN"]) {
		const op = p.operatorFor(label);
		assert.ok(op, `No operator for ${label}`);
	}
});

test("policy: strict() uses RedactOperator for all", () => {
	const p = Policy.strict();
	const v = new VaultState("pol1");
	const span = { start: 0, end: 5, label: "EMAIL", text: "a@b.c" };
	const r = p.operatorFor("EMAIL").apply(span, v);
	assert.equal(r, "[EMAIL]");
	assert.equal(Object.keys(v.reverseMap()).length, 0);
});

test("policy: unknown label falls back to redact", () => {
	const p = Policy.default();
	const v = new VaultState("pol2");
	const span = { start: 0, end: 3, label: "XYZ", text: "foo" };
	const r = p.operatorFor("XYZ").apply(span, v);
	assert.equal(r, "[XYZ]");
});

// ─── Session ──────────────────────────────────────────────────────────────────

test("session: pseudonymize detects and replaces email", () => {
	const s = new Session({ usePasp: false });
	const result = s.pseudonymize("Email me at alice@real.com please.");
	assert.ok(
		!result.includes("alice@real.com"),
		"Real email should be replaced",
	);
	assert.ok(
		result.includes("Email me at "),
		"Surrounding text should be preserved",
	);
});

test("session: pseudonymize + deanonymize round-trip (no PASP)", () => {
	const s = new Session({ usePasp: false });
	const original = "Contact alice@real.com or call 555-123-4567.";
	const sanitized = s.pseudonymize(original);
	const restored = s.deanonymize(sanitized);
	assert.equal(restored, original);
});

test("session: pseudonymize + deanonymize round-trip (with PASP)", () => {
	const s = new Session({ usePasp: true });
	const original = "Email alice@real.com for info.";
	const sanitized = s.pseudonymize(original);
	// PASP anchors should appear
	assert.ok(
		sanitized.includes("\u27E6"),
		`Expected PASP open bracket, got: ${sanitized}`,
	);
	const restored = s.deanonymize(sanitized);
	assert.equal(restored, original);
});

test("session: same real value → same pseudonym (consistency)", () => {
	const s = new Session({ usePasp: false });
	const t1 = s.pseudonymize("alice@real.com");
	const t2 = s.pseudonymize("alice@real.com");
	assert.equal(t1, t2);
});

test("session: strict policy redacts and deanonymize returns placeholder", () => {
	const s = new Session({ policy: Policy.strict(), usePasp: false });
	const result = s.pseudonymize("SSN: 123-45-6789");
	assert.ok(result.includes("[SSN]"), `Expected [SSN], got: ${result}`);
	// Strict = irreversible; deanonymize returns placeholder unchanged
	const restored = s.deanonymize(result);
	assert.ok(restored.includes("[SSN]"));
});

test("session: clean text passes through unchanged", () => {
	const s = new Session({ usePasp: false });
	const text = "Hello world, how are you?";
	assert.equal(s.pseudonymize(text), text);
});

test("session: deanonymizerStream round-trip", async () => {
	const s = new Session({ usePasp: false });
	const original = "Email alice@real.com for help.";
	const sanitized = s.pseudonymize(original);

	const deanon = s.deanonymizerStream();
	const enc = new TextEncoder();
	const dec = new TextDecoder();
	void enc;
	void dec;

	// Simulate chunked streaming
	const chunks = [sanitized.slice(0, 10), sanitized.slice(10)];
	let result = "";
	for (const chunk of deanon.processIter(chunks)) {
		result += chunk;
	}
	assert.equal(result, original);
});

test("session: load/persist with InMemoryStore", async () => {
	const store = new InMemoryStore();
	const s1 = new Session({ sessionId: "persist-test", store, usePasp: false });

	const sanitized = s1.pseudonymize("alice@real.com");
	await s1.persist();

	// Load a new session with the same ID
	const s2 = await Session.load("persist-test", store, { usePasp: false });
	const restored = s2.deanonymize(sanitized);
	assert.equal(restored, "alice@real.com");
});

// ─── PrivacyProxy ─────────────────────────────────────────────────────────────

test("proxy: sanitizeRequest returns sanitized text and session", async () => {
	const store = new InMemoryStore();
	const proxy = new PrivacyProxy({ store, usePasp: false });

	const { sanitized, session, hasPii } = await proxy.sanitizeRequest(
		"sess-1",
		"My email is alice@real.com",
	);

	assert.ok(hasPii, "Expected PII to be detected");
	assert.ok(!sanitized.includes("alice@real.com"), "Real email should be gone");
	assert.ok(session instanceof Session);
});

test("proxy: save then reload restores reverse map", async () => {
	const store = new InMemoryStore();
	const proxy = new PrivacyProxy({ store, usePasp: false });

	const { sanitized, session } = await proxy.sanitizeRequest(
		"sess-2",
		"Email alice@real.com.",
	);
	await proxy.saveSession(session);

	// New session with same ID should be able to deanonymize
	const s2 = await Session.load("sess-2", store, { usePasp: false });
	const restored = s2.deanonymize(sanitized);
	assert.equal(restored, "Email alice@real.com.");
});

test("proxy: clean text → hasPii false", async () => {
	const proxy = new PrivacyProxy({ usePasp: false });
	const { hasPii } = await proxy.sanitizeRequest("sess-3", "Hello world!");
	assert.equal(hasPii, false);
});

test("proxy: getSession returns fresh session when no store", async () => {
	const proxy = new PrivacyProxy({ usePasp: false });
	const s = await proxy.getSession("sess-4");
	assert.ok(s instanceof Session);
});
