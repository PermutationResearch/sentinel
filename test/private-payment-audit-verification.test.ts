import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import {
	canonicalIndependentAuditReport,
	type SignedIndependentAuditReport,
	verifyIndependentAuditReport,
} from "../src/private-payment-audit-verification.js";
import { privatePaymentDomainHash } from "../src/private-payment-crypto.js";

test("independent Ed25519 report becomes evidence only after signature and scope verification", () => {
	const keys = generateKeyPairSync("ed25519");
	const unsigned: Omit<SignedIndependentAuditReport, "signatureBase64Url"> = {
		version: "private-payment-independent-audit-v1",
		kind: "zk_circuit_and_verifier_audit",
		organizationId: "org_1",
		auditorOrganizationId: "independent-auditor",
		auditorPrincipalId: "auditor:lead",
		auditorKeyId: "audit-key-2026-01",
		artifactHash: privatePaymentDomainHash("audit-artifact", "circuit-v1"),
		status: "ACCEPTED",
		unresolvedCriticalFindings: 0,
		unresolvedHighFindings: 0,
		issuedAt: "2026-07-14T10:00:00.000Z",
		expiresAt: "2027-07-14T10:00:00.000Z",
	};
	const signatureBase64Url = sign(
		null,
		Buffer.from(canonicalIndependentAuditReport(unsigned), "utf8"),
		keys.privateKey,
	).toString("base64url");
	const report = { ...unsigned, signatureBase64Url };
	const trustedAuditorKey = {
		auditorOrganizationId: "independent-auditor",
		auditorPrincipalId: "auditor:lead",
		auditorKeyId: "audit-key-2026-01",
		publicKeyPem: keys.publicKey
			.export({ type: "spki", format: "pem" as const })
			.toString(),
		status: "ACTIVE" as const,
		validFrom: "2026-01-01T00:00:00.000Z",
		validUntil: "2027-01-01T00:00:00.000Z",
	};
	const evidence = verifyIndependentAuditReport({
		report,
		trustedAuditorKey,
		expectedOrganizationId: "org_1",
		verifiedAt: "2026-07-14T11:00:00.000Z",
	});
	assert.equal(evidence.signatureVerified, true);
	assert.equal(evidence.auditorKeyId, "audit-key-2026-01");
	assert.match(evidence.auditorPublicKeyHash ?? "", /^sha256:[a-f0-9]{64}$/);
	assert.match(evidence.reportSignatureHash, /^sha256:[a-f0-9]{64}$/);
	assert.throws(
		() =>
			verifyIndependentAuditReport({
				report: { ...report, status: "REJECTED" },
				trustedAuditorKey,
				expectedOrganizationId: "org_1",
				verifiedAt: "2026-07-14T11:00:00.000Z",
			}),
		/signature verification failed/,
	);
	assert.throws(
		() =>
			verifyIndependentAuditReport({
				report,
				trustedAuditorKey: {
					...trustedAuditorKey,
					auditorOrganizationId: "unrelated-auditor",
				},
				expectedOrganizationId: "org_1",
				verifiedAt: "2026-07-14T11:00:00.000Z",
			}),
		/does not match the trusted auditor key/,
	);
});
