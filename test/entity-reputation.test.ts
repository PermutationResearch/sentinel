import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
	type EntityScore,
	entityRiskSummary,
	normaliseEntity,
} from "../src/entity-reputation-store.js";

// ─── normaliseEntity ─────────────────────────────────────────────────────────

test("normaliseEntity: domain strips protocol and www", () => {
	assert.equal(
		normaliseEntity("domain", "https://www.example.com"),
		"example.com",
	);
	assert.equal(
		normaliseEntity("domain", "http://www.Example.COM"),
		"example.com",
	);
	assert.equal(normaliseEntity("domain", "EXAMPLE.COM"), "example.com");
});

test("normaliseEntity: domain strips path and query", () => {
	assert.equal(
		normaliseEntity("domain", "https://api.example.com/v1/users?page=1"),
		"api.example.com",
	);
});

test("normaliseEntity: domain preserves subdomain", () => {
	assert.equal(
		normaliseEntity("domain", "https://api.staging.example.com"),
		"api.staging.example.com",
	);
});

test("normaliseEntity: IP trims and lowercases", () => {
	assert.equal(normaliseEntity("ip", "  192.168.1.1  "), "192.168.1.1");
	assert.equal(normaliseEntity("ip", "::FFFF:127.0.0.1"), "::ffff:127.0.0.1");
});

test("normaliseEntity: package lowercases and preserves scope", () => {
	assert.equal(
		normaliseEntity("package", "@scope/My-Package"),
		"@scope/my-package",
	);
	assert.equal(normaliseEntity("package", "  Lodash  "), "lodash");
});

// ─── entityRiskSummary ───────────────────────────────────────────────────────

function makeEntity(overrides: Partial<EntityScore> = {}): EntityScore {
	return {
		type: "domain",
		value: "example.com",
		score: 50,
		count: 5,
		firstSeenAt: Date.now() - 86400000,
		lastSeenAt: Date.now(),
		tags: [],
		updatedAt: Date.now(),
		...overrides,
	};
}

test("entityRiskSummary: empty list returns null worst score", () => {
	const result = entityRiskSummary([]);
	assert.equal(result.worstScore, null);
	assert.deepEqual(result.flaggedEntities, []);
	assert.equal(result.blocked, false);
});

test("entityRiskSummary: all null entries returns null worst score", () => {
	const result = entityRiskSummary([null, null, null]);
	assert.equal(result.worstScore, null);
	assert.equal(result.blocked, false);
});

test("entityRiskSummary: trusted entities not flagged", () => {
	const result = entityRiskSummary([
		makeEntity({ score: 80 }),
		makeEntity({ score: 50 }),
	]);
	assert.equal(result.worstScore, 50);
	assert.deepEqual(result.flaggedEntities, []);
	assert.equal(result.blocked, false);
});

test("entityRiskSummary: score below -20 flagged", () => {
	const flagged = makeEntity({ score: -25, value: "evil.com" });
	const result = entityRiskSummary([makeEntity({ score: 50 }), flagged]);
	assert.equal(result.worstScore, -25);
	assert.equal(result.flaggedEntities.length, 1);
	assert.equal(result.flaggedEntities[0].value, "evil.com");
	assert.equal(result.blocked, false);
});

test("entityRiskSummary: score below -50 triggers blocked", () => {
	const result = entityRiskSummary([
		makeEntity({ score: -55, value: "malware.com" }),
		makeEntity({ score: 20 }),
	]);
	assert.equal(result.worstScore, -55);
	assert.equal(result.blocked, true);
});

test("entityRiskSummary: 'blocked' tag triggers blocked regardless of score", () => {
	const result = entityRiskSummary([
		makeEntity({ score: -25, tags: ["blocked"], value: "bad.com" }),
	]);
	assert.equal(result.blocked, true);
});

test("entityRiskSummary: entities with tags are flagged regardless of score", () => {
	const tagged = makeEntity({
		score: 10,
		tags: ["phishing"],
		value: "phish.com",
	});
	const result = entityRiskSummary([tagged]);
	assert.equal(result.flaggedEntities.length, 1);
	assert.equal(result.flaggedEntities[0].value, "phish.com");
});

test("entityRiskSummary: mixed null and present scores", () => {
	const result = entityRiskSummary([
		null,
		makeEntity({ score: 30 }),
		null,
		makeEntity({ score: -10 }),
	]);
	assert.equal(result.worstScore, -10);
	assert.equal(result.flaggedEntities.length, 0); // -10 is above -20
	assert.equal(result.blocked, false);
});

test("entityRiskSummary: worst score across multiple entities", () => {
	const result = entityRiskSummary([
		makeEntity({ score: 80 }),
		makeEntity({ score: -30 }),
		makeEntity({ score: 10 }),
		makeEntity({ score: -60 }),
	]);
	assert.equal(result.worstScore, -60);
	assert.equal(result.blocked, true); // -60 < -50
	assert.equal(result.flaggedEntities.length, 2); // -30 and -60
});

test("writeEntityFeedback preserves concurrent updates for the same entity", async () => {
	const dir = mkdtempSync(join(tmpdir(), "entity-rep-"));
	const prevFile = process.env.ENTITY_REP_DB_FILE;
	const prevRedis = process.env.REDIS_URL;
	try {
		process.env.ENTITY_REP_DB_FILE = join(dir, "entity-reputation.json");
		delete process.env.REDIS_URL;
		const mod = (await import(
			`../src/entity-reputation-store.ts?t=${Date.now()}_${Math.random()}`
		)) as typeof import("../src/entity-reputation-store.js");

		await Promise.all([
			mod.writeEntityFeedback({
				type: "domain",
				value: "https://Example.com/a",
				delta: -5,
				reason: "test-a",
			}),
			mod.writeEntityFeedback({
				type: "domain",
				value: "example.com",
				delta: -7,
				reason: "test-b",
			}),
		]);

		const score = await mod.getEntityScore("domain", "example.com");
		assert.equal(score?.count, 2);
		assert.equal(score?.score, -12);
	} finally {
		if (prevFile === undefined) delete process.env.ENTITY_REP_DB_FILE;
		else process.env.ENTITY_REP_DB_FILE = prevFile;
		if (prevRedis === undefined) delete process.env.REDIS_URL;
		else process.env.REDIS_URL = prevRedis;
		rmSync(dir, { recursive: true, force: true });
	}
});
