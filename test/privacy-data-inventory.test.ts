import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
	classifyStoredField,
	inventoryStoredRecord,
	PERSISTENCE_MODULE_INVENTORY,
	PRIVACY_DATASETS,
} from "../src/privacy/data-inventory.js";

const REPO_ROOT = fileURLToPath(new URL("../", import.meta.url));
const SRC_ROOT = fileURLToPath(new URL("../src/", import.meta.url));

// `.query(` finds database calls; Hono's `c.req.query(...)` reads a URL
// parameter and persists nothing, so it is not counted.
const PERSISTENCE_MARKER =
	/\b(?:writeJsonFileAtomic|readJsonFile|redis(?:Get|Set|SetNx|Del|Zadd|Incr|IncrByFloat)|getPgPool|PoolClient|DATABASE_URL)\b|(?<!\breq)\.query\s*\(/;

function typescriptFiles(dir: string): string[] {
	const files: string[] = [];
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const path = `${dir}/${entry.name}`;
		if (entry.isDirectory()) files.push(...typescriptFiles(path));
		else if (entry.isFile() && entry.name.endsWith(".ts")) files.push(path);
	}
	return files;
}

function repoRelative(path: string): string {
	return path
		.slice(REPO_ROOT.length)
		.replaceAll("\\", "/")
		.replace(/\/{2,}/g, "/");
}

test("privacy inventory has unique datasets and existing source modules", () => {
	const ids = PRIVACY_DATASETS.map((dataset) => dataset.id);
	assert.equal(
		new Set(ids).size,
		ids.length,
		"privacy dataset ids must be unique",
	);
	for (const dataset of PRIVACY_DATASETS) {
		assert.ok(
			dataset.sourceModules.length > 0,
			`${dataset.id} has no source owner`,
		);
		for (const sourceModule of dataset.sourceModules) {
			assert.ok(
				existsSync(`${REPO_ROOT}${sourceModule}`),
				`${dataset.id} references missing ${sourceModule}`,
			);
		}
	}
});

test("every persistence-owning source module is present in the privacy inventory", () => {
	const persistenceModules = typescriptFiles(SRC_ROOT)
		.filter((path) => PERSISTENCE_MARKER.test(readFileSync(path, "utf8")))
		.map(repoRelative)
		.sort();
	const missing = persistenceModules.filter(
		(module) => !PERSISTENCE_MODULE_INVENTORY.has(module),
	);
	assert.deepEqual(
		missing,
		[],
		`unclassified persistence modules: ${missing.join(", ")}`,
	);
});

test("field classifier applies stricter handling to identity, secrets, and financial data", () => {
	assert.equal(
		classifyStoredField("users", "users.0.email").classification,
		"restricted",
	);
	assert.equal(
		classifyStoredField("users", "users.0.apiKey").classification,
		"restricted",
	);
	assert.equal(
		classifyStoredField("compliance_cases", "cases.0.beneficialOwnerRef")
			.classification,
		"regulated",
	);
	assert.equal(
		classifyStoredField("credit_and_servicing", "loans.0.principalCents")
			.classification,
		"regulated",
	);
	assert.equal(
		classifyStoredField(
			"veilstream_reversible_vaults",
			"realToEntry.EMAIL.real",
		).classification,
		"restricted",
	);
	assert.equal(
		classifyStoredField(
			"operational_metrics_and_escalations",
			"byDate.2026-07-14.count",
		).classification,
		"confidential",
	);
	assert.deepEqual(
		classifyStoredField("private_payment_operations", "journals.0.amountMinor")
			.purposes,
		["regulatory_compliance", "privacy_delivery", "audit_and_disputes"],
	);
});

test("unknown datasets cannot be classified through a permissive fallback", () => {
	assert.throws(
		() => classifyStoredField("not-in-the-inventory", "payload.email"),
		/Unknown privacy dataset/,
	);
});

test("record inventory classifies every persisted leaf and rejects unknown sensitive fields", () => {
	const fields = inventoryStoredRecord("users", [
		{
			id: "usr_1",
			email: "person@example.com",
			apiKey: "secret",
			credits: 10,
		},
	]);
	assert.deepEqual(fields.map((field) => field.path).sort(), [
		"[].apiKey",
		"[].credits",
		"[].email",
		"[].id",
	]);
	assert.throws(
		() =>
			inventoryStoredRecord("operational_metrics_and_escalations", {
				bankAccount: "should require an explicit rule",
			}),
		/Sensitive field has no explicit privacy rule/,
	);
});
