import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";
import type { Pool } from "../src/pg-storage.js";
import {
	ACCESS_GRANTS_POSTGRES_DDL,
	AccessDeniedError,
	Ed25519AccessReceiptSigner,
	PostgresPurposeBoundAccessController,
	verifyAccessReceipt,
} from "../src/privacy/access-grants.js";

type QueryCall = { text: string; values?: unknown[] };

function signer() {
	const keys = generateKeyPairSync("ed25519");
	return new Ed25519AccessReceiptSigner({
		keyId: "privacy-receipts-2026-01",
		privateKeyPem: keys.privateKey
			.export({ type: "pkcs8", format: "pem" })
			.toString(),
		publicKeyPem: keys.publicKey
			.export({ type: "spki", format: "pem" })
			.toString(),
	});
}

function accessPool(grant: boolean) {
	const calls: QueryCall[] = [];
	const grantRow = {
		grant_id: "00000000-0000-0000-0000-000000000111",
		organization_id: "org_access_alpha",
		resource_id: "ev1_00000000-0000-0000-0000-000000000222",
		grantee_principal_id: "user:reader",
		purpose: "custody_and_title",
		operations: ["read"],
		legal_basis: "contract",
		authorization_ref_hash: `sha256:${"a".repeat(64)}`,
		not_before: new Date(Date.now() - 60_000),
		expires_at: new Date(Date.now() + 60_000),
		issued_by: "user:issuer",
		approved_by: "user:approver",
		issued_at: new Date(Date.now() - 60_000),
		approved_at: new Date(Date.now() - 30_000),
		status: "active",
		revoked_at: null,
		revoked_by: null,
	};
	const query = async (text: string, values?: unknown[]) => {
		calls.push({ text, values });
		if (
			text.includes("SELECT * FROM privacy_access_grants") &&
			text.includes("status='active'")
		)
			return { rows: grant ? [grantRow] : [] };
		if (text.includes("SELECT * FROM privacy_access_grants"))
			return { rows: [] };
		return { rows: [] };
	};
	const pool = {
		query,
		async connect() {
			return { query, release() {} };
		},
		async end() {},
	} as unknown as Pool;
	return { pool, calls };
}

const request = {
	context: {
		organizationId: "org_access_alpha",
		principalId: "user:reader",
		purpose: "custody_and_title" as const,
	},
	resourceId: "ev1_00000000-0000-0000-0000-000000000222",
	operation: "read" as const,
	requestId: "request-access-1",
	justification: "Review custody evidence for approved facility FAC-22",
};

test("active exact-purpose grant produces a signed immutable allow receipt", async () => {
	const recorded = accessPool(true);
	const receiptSigner = signer();
	const controller = new PostgresPurposeBoundAccessController(
		recorded.pool,
		receiptSigner,
	);
	const receipt = await controller.authorize(request);
	assert.equal(receipt.payload.decision, "allow");
	assert.equal(receipt.payload.grantId, "00000000-0000-0000-0000-000000000111");
	assert.equal(await verifyAccessReceipt(receipt, receiptSigner), true);
	assert.match(receipt.payload.justificationHash, /^sha256:[a-f0-9]{64}$/);
	assert.equal(
		JSON.stringify(recorded.calls).includes(request.justification),
		false,
	);
	assert.equal(recorded.calls.at(-1)?.text, "COMMIT");
});

test("denied access is committed as a signed receipt before error propagation", async () => {
	const recorded = accessPool(false);
	const receiptSigner = signer();
	const controller = new PostgresPurposeBoundAccessController(
		recorded.pool,
		receiptSigner,
	);
	let denial: AccessDeniedError | undefined;
	try {
		await controller.authorize(request);
	} catch (error) {
		if (error instanceof AccessDeniedError) denial = error;
		else throw error;
	}
	assert.ok(denial);
	assert.equal(denial.receipt.payload.decision, "deny");
	assert.equal(denial.receipt.payload.reasonCode, "NO_ACTIVE_PURPOSE_GRANT");
	assert.equal(await verifyAccessReceipt(denial.receipt, receiptSigner), true);
	assert.ok(
		recorded.calls.some((call) =>
			call.text.includes("INSERT INTO privacy_access_receipts"),
		),
	);
	assert.equal(recorded.calls.at(-1)?.text, "COMMIT");
});

test("access receipt signature fails after payload tampering", async () => {
	const recorded = accessPool(true);
	const receiptSigner = signer();
	const controller = new PostgresPurposeBoundAccessController(
		recorded.pool,
		receiptSigner,
	);
	const receipt = await controller.authorize(request);
	receipt.payload.operation = "destroy";
	assert.equal(await verifyAccessReceipt(receipt, receiptSigner), false);
});

test("access tables enforce tenant RLS and append-only receipts", () => {
	assert.match(ACCESS_GRANTS_POSTGRES_DDL, /organization_id TEXT NOT NULL/);
	assert.match(ACCESS_GRANTS_POSTGRES_DDL, /FORCE ROW LEVEL SECURITY/);
	assert.match(ACCESS_GRANTS_POSTGRES_DDL, /privacy_org_isolation/);
	assert.match(ACCESS_GRANTS_POSTGRES_DDL, /BEFORE UPDATE OR DELETE/);
	assert.match(ACCESS_GRANTS_POSTGRES_DDL, /append-only/);
	assert.match(ACCESS_GRANTS_POSTGRES_DDL, /approved_by <> issued_by/);
});
