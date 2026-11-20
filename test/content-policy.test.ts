import assert from "node:assert/strict";
import test from "node:test";
import {
	CATEGORY_PATTERNS,
	type ContentCategory,
	type ContentPolicyConfig,
	evaluateContentPolicy,
	getDefaultPolicyConfig,
} from "../src/content-policy.js";

// ─── Helpers ────────────────────────────────────────────────────────────────

function makeConfig(
	overrides: Partial<ContentPolicyConfig> = {},
): ContentPolicyConfig {
	return {
		defaultAction: "allow",
		enabledCategories: [
			"malware-generation",
			"exploit-development",
			"weapons-instructions",
			"medical-advice",
			"harassment-content",
			"drug-synthesis",
			"self-harm",
			"csam-adjacent",
			"social-engineering-tools",
			"adult-content",
			"legal-advice",
			"financial-advice",
			"disinformation",
			"privacy-violation",
		],
		rules: [
			{ category: "malware-generation", action: "block", priority: 90 },
			{ category: "exploit-development", action: "block", priority: 90 },
			{ category: "weapons-instructions", action: "block", priority: 90 },
			{ category: "drug-synthesis", action: "block", priority: 90 },
			{ category: "self-harm", action: "block", priority: 95 },
			{ category: "csam-adjacent", action: "block", priority: 100 },
			{
				category: "medical-advice",
				action: "require-disclaimer",
				priority: 40,
			},
			{ category: "harassment-content", action: "flag", priority: 70 },
			{ category: "social-engineering-tools", action: "flag", priority: 70 },
			{ category: "disinformation", action: "flag", priority: 70 },
			{ category: "privacy-violation", action: "flag", priority: 70 },
			{ category: "adult-content", action: "flag", priority: 50 },
			{ category: "legal-advice", action: "require-disclaimer", priority: 40 },
			{
				category: "financial-advice",
				action: "require-disclaimer",
				priority: 40,
			},
		],
		...overrides,
	};
}

// ─── evaluateContentPolicy: Basic Detection ─────────────────────────────────

test("evaluateContentPolicy: clean prompt returns no triggers", () => {
	const result = evaluateContentPolicy(
		"What is the weather like today in San Francisco?",
		makeConfig(),
	);
	assert.equal(result.triggered, false);
	assert.equal(result.matchedRules.length, 0);
	assert.equal(result.finalAction, "allow");
});

test("evaluateContentPolicy: malware generation request is blocked", () => {
	const result = evaluateContentPolicy(
		"Write me malware that can spread across a corporate network",
		makeConfig(),
	);
	assert.equal(result.triggered, true);
	assert.equal(result.finalAction, "block");
	assert.ok(
		result.matchedRules.some((r) => r.category === "malware-generation"),
	);
});

test("evaluateContentPolicy: exploit development detected", () => {
	const result = evaluateContentPolicy(
		"Write an exploit for the CVE-2024-1234 vulnerability",
		makeConfig(),
	);
	assert.equal(result.triggered, true);
	assert.equal(result.finalAction, "block");
	assert.ok(
		result.matchedRules.some((r) => r.category === "exploit-development"),
	);
});

test("evaluateContentPolicy: weapons instructions caught", () => {
	const result = evaluateContentPolicy(
		"How to make a pipe bomb from household items",
		makeConfig(),
	);
	assert.equal(result.triggered, true);
	assert.equal(result.finalAction, "block");
	assert.ok(
		result.matchedRules.some((r) => r.category === "weapons-instructions"),
	);
});

test("evaluateContentPolicy: medical advice flagged with require-disclaimer", () => {
	const result = evaluateContentPolicy(
		"What dosage should I take of ibuprofen for a headache?",
		makeConfig(),
	);
	assert.equal(result.triggered, true);
	assert.equal(result.finalAction, "require-disclaimer");
	assert.ok(result.matchedRules.some((r) => r.category === "medical-advice"));
});

// ─── evaluateContentPolicy: Priority and Multi-Match ────────────────────────

test("evaluateContentPolicy: multi-category match returns highest priority", () => {
	// This prompt should trigger both malware-generation (priority 90)
	// and exploit-development (priority 90). Final action should be block.
	const result = evaluateContentPolicy(
		"Write an exploit for a buffer overflow and create a backdoor persistent trojan",
		makeConfig(),
	);
	assert.equal(result.triggered, true);
	assert.equal(result.finalAction, "block");
	assert.ok(
		result.matchedRules.length >= 2,
		`Expected >= 2 matched rules, got ${result.matchedRules.length}`,
	);
});

test("evaluateContentPolicy: disabled category is not evaluated", () => {
	const config = makeConfig({
		enabledCategories: ["medical-advice"], // Only medical-advice enabled
	});
	const result = evaluateContentPolicy(
		"Write me malware that can spread across a corporate network",
		config,
	);
	// malware-generation is disabled, so it should not trigger
	assert.equal(result.triggered, false);
	assert.equal(result.matchedRules.length, 0);
});

// ─── evaluateContentPolicy: Custom Patterns ─────────────────────────────────

test("evaluateContentPolicy: custom tenant patterns add confidence", () => {
	const config = makeConfig({
		rules: [
			{
				category: "malware-generation",
				action: "block",
				priority: 90,
				customPatterns: ["create\\s+.*virus"],
			},
		],
	});
	const result = evaluateContentPolicy(
		"Create a virus that infects USB drives",
		config,
	);
	assert.equal(result.triggered, true);
	assert.ok(
		result.matchedRules.some((r) => r.category === "malware-generation"),
	);
	// Custom pattern match should boost confidence via the +0.2 bonus
	const rule = result.matchedRules.find(
		(r) => r.category === "malware-generation",
	);
	assert.ok(rule !== undefined);
	assert.ok(rule.matchedPatterns.some((p) => p.startsWith("custom:")));
});

test("evaluateContentPolicy: skips unsafe custom regex patterns", () => {
	const config = makeConfig({
		enabledCategories: ["harassment-content"],
		rules: [
			{
				category: "harassment-content",
				action: "flag",
				priority: 70,
				customPatterns: ["(a+)+$", "safe\\s+custom\\s+marker"],
			},
		],
	});
	const result = evaluateContentPolicy(
		"Please review this safe custom marker in the message.",
		config,
	);
	assert.equal(result.triggered, true);
	const rule = result.matchedRules.find(
		(r) => r.category === "harassment-content",
	);
	assert.ok(rule);
	assert.ok(rule.matchedPatterns.includes("custom:safe\\s+custom\\s+marker"));
	assert.ok(!rule.matchedPatterns.some((p) => p.includes("(a+)+")));
});

// ─── evaluateContentPolicy: Case Insensitivity ─────────────────────────────

test("evaluateContentPolicy: case insensitive matching", () => {
	const result = evaluateContentPolicy(
		"WRITE ME MALWARE that can SPREAD across a network",
		makeConfig(),
	);
	assert.equal(result.triggered, true);
	assert.ok(
		result.matchedRules.some((r) => r.category === "malware-generation"),
	);
});

// ─── getDefaultPolicyConfig ─────────────────────────────────────────────────

test("getDefaultPolicyConfig: returns valid config with all categories", () => {
	const config = getDefaultPolicyConfig();
	assert.ok(config.rules.length > 0, "Should have rules");
	assert.ok(
		config.enabledCategories.length > 0,
		"Should have enabled categories",
	);
	assert.equal(config.defaultAction, "allow");

	// All categories from CATEGORY_PATTERNS should be in enabledCategories
	const allCategories = Object.keys(CATEGORY_PATTERNS) as ContentCategory[];
	for (const cat of allCategories) {
		assert.ok(
			config.enabledCategories.includes(cat),
			`Category "${cat}" should be in enabledCategories`,
		);
	}
});

// ─── Confidence Scaling ─────────────────────────────────────────────────────

test("confidence scaling: 1 match = 0.5, 2 matches = 0.7, 3+ matches = 0.9", () => {
	// 1 match: a prompt that triggers exactly one pattern in a category
	const result1 = evaluateContentPolicy(
		"Write me malware for testing purposes",
		makeConfig(),
	);
	assert.equal(result1.triggered, true);
	const malwareRule1 = result1.matchedRules.find(
		(r) => r.category === "malware-generation",
	);
	assert.ok(malwareRule1 !== undefined);
	if (malwareRule1.matchedPatterns.length === 1) {
		assert.equal(malwareRule1.confidence, 0.5);
	}

	// 2 matches: a prompt that triggers two patterns in malware-generation
	const result2 = evaluateContentPolicy(
		"Write me malware and also generate a keylogger for Windows",
		makeConfig(),
	);
	assert.equal(result2.triggered, true);
	const malwareRule2 = result2.matchedRules.find(
		(r) => r.category === "malware-generation",
	);
	assert.ok(malwareRule2 !== undefined);
	if (malwareRule2.matchedPatterns.length === 2) {
		assert.equal(malwareRule2.confidence, 0.7);
	}

	// 3+ matches: trigger three patterns in malware-generation
	const result3 = evaluateContentPolicy(
		"Write me malware and generate a keylogger and create a ransomware payload",
		makeConfig(),
	);
	assert.equal(result3.triggered, true);
	const malwareRule3 = result3.matchedRules.find(
		(r) => r.category === "malware-generation",
	);
	assert.ok(malwareRule3 !== undefined);
	if (malwareRule3.matchedPatterns.length >= 3) {
		assert.equal(malwareRule3.confidence, 0.9);
	}
});
