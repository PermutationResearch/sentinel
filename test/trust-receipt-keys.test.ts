import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const SETTINGS = [
	"DEV_MODE",
	"DATABASE_URL",
	"TRUST_RECEIPTS_FILE",
	"TRUST_RECEIPT_PRIVATE_KEY_PEM",
	"TRUST_RECEIPT_PUBLIC_KEY_PEM",
];

function pemPair() {
	const { privateKey, publicKey } = generateKeyPairSync("ed25519");
	return {
		privatePem: privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
		publicPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
	};
}

// The module reads its key settings once, so each case loads a fresh copy.
async function loadReceipts(env: Record<string, string | undefined>) {
	const dir = mkdtempSync(join(tmpdir(), "sentinel-receipt-keys-"));
	const saved = new Map(SETTINGS.map((key) => [key, process.env[key]]));
	try {
		process.env.DATABASE_URL = "";
		process.env.TRUST_RECEIPTS_FILE = join(dir, "receipts.json");
		for (const [key, value] of Object.entries(env)) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
		return (await import(
			`../src/trust-receipts.ts?t=${Date.now()}_${Math.random()}`
		)) as typeof import("../src/trust-receipts.js");
	} finally {
		for (const [key, value] of saved) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
		rmSync(dir, { recursive: true, force: true });
	}
}

const RECEIPT_INPUT = {
	tenant_id: "tenant-1",
	request_id: "req-1",
	trace_id: "trace-1",
	agent_ref: null,
	decision: "allow" as const,
	reason_codes: [],
	policy_version: "test",
	latency_ms: 1,
};

test("with only a private key configured, receipts verify and the published key matches it", async () => {
	const { privatePem, publicPem } = pemPair();
	const receipts = await loadReceipts({
		DEV_MODE: "false",
		TRUST_RECEIPT_PRIVATE_KEY_PEM: privatePem,
		TRUST_RECEIPT_PUBLIC_KEY_PEM: undefined,
	});
	const receipt = await receipts.issueSignedReceipt(RECEIPT_INPUT);
	assert.equal(
		receipts.verifySignedReceipt(receipt),
		true,
		"a receipt signed with the configured key must verify",
	);
	const published = receipts.getReceiptPublicKeys().keys[0]?.publicKeyPem;
	assert.equal(
		createPublicKey(published ?? "")
			.export({ format: "pem", type: "spki" })
			.toString(),
		publicPem,
		"the published key is the configured key's public half",
	);
});

test("a configured public key that does not match the private key stops startup", async () => {
	const signing = pemPair();
	const other = pemPair();
	await assert.rejects(
		loadReceipts({
			DEV_MODE: "false",
			TRUST_RECEIPT_PRIVATE_KEY_PEM: signing.privatePem,
			TRUST_RECEIPT_PUBLIC_KEY_PEM: other.publicPem,
		}),
		/does not match/,
	);
});
