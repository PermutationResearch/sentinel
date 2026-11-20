import assert from "node:assert/strict";
import test from "node:test";
import type { Pool } from "../src/pg-storage.js";
import { privatePaymentDomainHash } from "../src/private-payment-crypto.js";
import {
	PRIVATE_PAYMENT_POSTGRES_DDL,
	PrivatePaymentPgRepository,
} from "../src/private-payment-pg.js";

const hash = (value: string) => privatePaymentDomainHash("pg-fixture", value);

test("private payment PostgreSQL schema enforces tenant RLS, atomic outbox, and balanced journals", () => {
	assert.match(PRIVATE_PAYMENT_POSTGRES_DDL, /ENABLE ROW LEVEL SECURITY/);
	assert.match(PRIVATE_PAYMENT_POSTGRES_DDL, /FORCE ROW LEVEL SECURITY/);
	assert.match(PRIVATE_PAYMENT_POSTGRES_DDL, /private_payment_outbox/);
	assert.match(
		PRIVATE_PAYMENT_POSTGRES_DDL,
		/private_payment_assert_balanced_journal/,
	);
	assert.match(PRIVATE_PAYMENT_POSTGRES_DDL, /debit_total <> credit_total/);
	assert.match(PRIVATE_PAYMENT_POSTGRES_DDL, /private_payment_outbox/);
	assert.match(PRIVATE_PAYMENT_POSTGRES_DDL, /app\.system_worker/);
	assert.match(PRIVATE_PAYMENT_POSTGRES_DDL, /private_payment_outbox/);
	assert.match(PRIVATE_PAYMENT_POSTGRES_DDL, /private_payment_audit_evidence/);
	assert.match(
		PRIVATE_PAYMENT_POSTGRES_DDL,
		/auditor_organization_id <> organization_id/,
	);
	assert.match(
		PRIVATE_PAYMENT_POSTGRES_DDL,
		/accepted_by <> auditor_principal_id/,
	);
});

test("journal posting validates segregation and balance before one database transaction", async () => {
	const calls: string[] = [];
	const query = async (text: string) => {
		calls.push(text);
		if (text.includes("SELECT version FROM private_payment_aggregates"))
			return { rows: [{ version: "2" }] };
		if (text.includes("SELECT event_hash FROM private_payment_events"))
			return { rows: [{ event_hash: "sha256:previous" }] };
		return { rows: [] };
	};
	const pool = {
		query,
		async connect() {
			return { query, release() {} };
		},
		async end() {},
	} as unknown as Pool;
	const repository = new PrivatePaymentPgRepository(pool);
	const base = {
		organizationId: "org_1",
		principalId: "accountant",
		evidenceOperatorPrincipalIds: ["operator"],
		instructionId: "ppi_1",
		expectedVersion: 2,
		journalId: "journal_1",
		kind: "SETTLEMENT" as const,
		currency: "USD",
		isoEventHash: hash("iso"),
		chainReceiptHash: hash("chain"),
		postedAt: "2026-07-14T10:00:00.000Z",
		lines: [
			{ account: "clearing", debitMinor: "100", creditMinor: "0" },
			{ account: "cash", debitMinor: "0", creditMinor: "100" },
		],
		nextState: "RECONCILED",
		nextSnapshot: { state: "RECONCILED" },
		idempotencyKey: "journal-post-1",
	};
	await assert.rejects(
		repository.postJournal({
			...base,
			principalId: "operator",
			evidenceOperatorPrincipalIds: ["operator"],
		}),
		/different principals/,
	);
	await assert.rejects(
		repository.postJournal({
			...base,
			lines: [{ account: "cash", debitMinor: "100", creditMinor: "0" }],
		}),
		/not balanced/,
	);
	const result = await repository.postJournal(base);
	assert.equal(result.version, 3);
	assert.equal(calls[0], "BEGIN");
	assert.ok(
		calls.some((text) => text.includes("INSERT INTO private_payment_journals")),
	);
	assert.ok(
		calls.some((text) => text.includes("INSERT INTO private_payment_outbox")),
	);
	assert.equal(calls.at(-1), "COMMIT");
});

test("verified signer-bound audit evidence is persisted atomically", async () => {
	const calls: Array<{ text: string; values?: unknown[] }> = [];
	const query = async (text: string, values?: unknown[]) => {
		calls.push({ text, values });
		if (text.includes("SELECT version FROM private_payment_aggregates"))
			return { rows: [] };
		if (text.includes("SELECT event_hash FROM private_payment_events"))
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
	const repository = new PrivatePaymentPgRepository(pool);
	const evidence = {
		kind: "zk_circuit_and_verifier_audit" as const,
		organizationId: "org_1",
		auditorOrganizationId: "external-auditor",
		auditorPrincipalId: "auditor:lead",
		auditorKeyId: "key-2026-01",
		auditorPublicKeyHash: hash("auditor-key"),
		artifactHash: hash("artifact"),
		reportSignatureHash: hash("signature"),
		signatureVerified: true,
		status: "ACCEPTED" as const,
		unresolvedCriticalFindings: 0,
		unresolvedHighFindings: 0,
		issuedAt: "2026-07-14T09:00:00.000Z",
		expiresAt: "2027-07-14T09:00:00.000Z",
	};
	await assert.rejects(
		repository.recordAuditEvidence({
			organizationId: "org_1",
			principalId: "risk:acceptor",
			expectedVersion: 0,
			evidence: { ...evidence, signatureVerified: false },
			acceptedAt: "2026-07-14T10:00:00.000Z",
			idempotencyKey: "audit-1",
			nextSnapshot: { audits: 1 },
		}),
		/signature must be verified/,
	);
	const result = await repository.recordAuditEvidence({
		organizationId: "org_1",
		principalId: "risk:acceptor",
		expectedVersion: 0,
		evidence,
		acceptedAt: "2026-07-14T10:00:00.000Z",
		idempotencyKey: "audit-1",
		nextSnapshot: { audits: 1 },
	});
	assert.equal(result.version, 1);
	const insert = calls.find(({ text }) =>
		text.includes("INSERT INTO private_payment_audit_evidence"),
	);
	assert.ok(insert);
	assert.equal(insert.values?.length, 16);
	assert.match(insert.text, /signature_verified/);
	assert.match(insert.text, /TRUE/);
	assert.equal(calls.at(-1)?.text, "COMMIT");
});
