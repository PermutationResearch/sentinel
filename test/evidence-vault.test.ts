import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import {
	AesGcmEvidenceKeyProvider,
	EVIDENCE_VAULT_POSTGRES_DDL,
	EvidenceVault,
	EvidenceVaultIntegrityError,
	EvidenceVaultPurposeError,
	InMemoryEvidenceVaultStore,
} from "../src/privacy/evidence-vault.js";

const context = {
	organizationId: "org_evidence_alpha",
	principalId: "user:evidence-operator",
	purpose: "custody_and_title" as const,
};

function keyProvider(keyId = "kek-2026-01", key = randomBytes(32)) {
	return new AesGcmEvidenceKeyProvider(keyId, new Map([[keyId, key]]));
}

test("evidence vault stores only envelope ciphertext and restores authenticated bytes", async () => {
	const store = new InMemoryEvidenceVaultStore();
	const vault = new EvidenceVault(store, keyProvider());
	const plaintext = Buffer.from(
		"Confidential title document: VIN 1EXAMPLE and owner Alice",
	);
	const stored = await vault.storeEvidence({
		context,
		plaintext,
		contentType: "application/pdf",
		classification: "regulated",
		bindingRefHash: `sha256:${"a".repeat(64)}`,
	});

	const persisted = await store.get(context, stored.evidenceId);
	assert.ok(persisted);
	assert.equal(
		JSON.stringify(persisted).includes(plaintext.toString("utf8")),
		false,
	);
	assert.notEqual(persisted.ciphertext, plaintext.toString("base64url"));
	assert.equal(persisted.wrappedDataKey.wrappedKey.length > 0, true);

	const restored = await vault.readEvidence({
		context,
		evidenceId: stored.evidenceId,
	});
	assert.deepEqual(restored.plaintext, plaintext);
	assert.equal(restored.contentType, "application/pdf");
	assert.equal(restored.plaintextHash, stored.plaintextHash);
});

test("evidence access is organization- and purpose-bound", async () => {
	const store = new InMemoryEvidenceVaultStore();
	const vault = new EvidenceVault(store, keyProvider());
	const stored = await vault.storeEvidence({
		context,
		plaintext: Buffer.from("signed appraisal"),
		contentType: "application/json",
		classification: "restricted",
	});

	await assert.rejects(
		vault.readEvidence({
			context: { ...context, organizationId: "org_evidence_beta" },
			evidenceId: stored.evidenceId,
		}),
		/not found/,
	);
	await assert.rejects(
		vault.readEvidence({
			context: { ...context, purpose: "credit_underwriting" },
			evidenceId: stored.evidenceId,
		}),
		EvidenceVaultPurposeError,
	);
});

test("ciphertext and authenticated metadata tampering fail closed", async () => {
	const store = new InMemoryEvidenceVaultStore();
	const provider = keyProvider();
	const vault = new EvidenceVault(store, provider);
	const stored = await vault.storeEvidence({
		context,
		plaintext: Buffer.from("trustee custody acknowledgement"),
		contentType: "application/pdf",
		classification: "regulated",
	});
	const record = await store.get(context, stored.evidenceId);
	assert.ok(record);
	record.ciphertext = `${record.ciphertext[0] === "A" ? "B" : "A"}${record.ciphertext.slice(1)}`;

	const tamperedStore = {
		put: store.put.bind(store),
		async get() {
			return record;
		},
		replaceWrappedDataKey: store.replaceWrappedDataKey.bind(store),
		destroy: store.destroy.bind(store),
	};
	const tamperedVault = new EvidenceVault(tamperedStore, provider);
	await assert.rejects(
		tamperedVault.readEvidence({ context, evidenceId: stored.evidenceId }),
		EvidenceVaultIntegrityError,
	);

	record.ciphertext =
		(await store.get(context, stored.evidenceId))?.ciphertext ?? "";
	record.contentType = "text/plain";
	await assert.rejects(
		tamperedVault.readEvidence({ context, evidenceId: stored.evidenceId }),
		EvidenceVaultIntegrityError,
	);
});

test("wrapping keys rotate without retaining the old wrapper", async () => {
	const store = new InMemoryEvidenceVaultStore();
	const oldProvider = keyProvider("kek-old");
	const newProvider = keyProvider("kek-new");
	const oldVault = new EvidenceVault(store, oldProvider);
	const stored = await oldVault.storeEvidence({
		context,
		plaintext: Buffer.from("insured value statement"),
		contentType: "application/json",
		classification: "regulated",
	});
	const oldWrapper = (await store.get(context, stored.evidenceId))
		?.wrappedDataKey;

	await oldVault.rotateWrappingKey({
		context,
		evidenceId: stored.evidenceId,
		newKeyProvider: newProvider,
	});
	const rotated = await store.get(context, stored.evidenceId);
	assert.equal(rotated?.wrappedDataKey.keyId, "kek-new");
	assert.notEqual(rotated?.wrappedDataKey.wrappedKey, oldWrapper?.wrappedKey);

	const newVault = new EvidenceVault(store, newProvider);
	const restored = await newVault.readEvidence({
		context,
		evidenceId: stored.evidenceId,
	});
	assert.equal(restored.plaintext.toString(), "insured value statement");
	await assert.rejects(
		oldVault.readEvidence({ context, evidenceId: stored.evidenceId }),
		EvidenceVaultIntegrityError,
	);
});

test("crypto-shredding removes ciphertext and wrapped data key", async () => {
	const store = new InMemoryEvidenceVaultStore();
	const vault = new EvidenceVault(store, keyProvider());
	const stored = await vault.storeEvidence({
		context,
		plaintext: Buffer.from("document scheduled for deletion"),
		contentType: "text/plain",
		classification: "restricted",
	});
	assert.equal(
		await vault.destroyEvidence({ context, evidenceId: stored.evidenceId }),
		true,
	);
	const destroyed = await store.get(context, stored.evidenceId);
	assert.equal(destroyed?.status, "destroyed");
	assert.equal(destroyed?.ciphertext, "");
	assert.equal(destroyed?.wrappedDataKey.wrappedKey, "");
	await assert.rejects(
		vault.readEvidence({ context, evidenceId: stored.evidenceId }),
		/not found/,
	);
});

test("PostgreSQL evidence storage is tenant-scoped and fail-closed", () => {
	assert.match(EVIDENCE_VAULT_POSTGRES_DDL, /organization_id TEXT NOT NULL/);
	assert.match(EVIDENCE_VAULT_POSTGRES_DDL, /wrapped_data_key JSONB/);
	assert.match(EVIDENCE_VAULT_POSTGRES_DDL, /FORCE ROW LEVEL SECURITY/);
	assert.match(
		EVIDENCE_VAULT_POSTGRES_DDL,
		/current_setting\('app\.organization_id'/,
	);
	assert.match(EVIDENCE_VAULT_POSTGRES_DDL, /status='destroyed'/);
});
