import assert from "node:assert/strict";
import test from "node:test";
import { evaluateIndependentPrivatePaymentAudits } from "../src/private-payment-audits.js";
import { privatePaymentDomainHash } from "../src/private-payment-crypto.js";
import { PRIVATE_PAYMENT_LAUNCH_EVIDENCE } from "../src/private-payments.js";

const hash = (value: string) =>
	privatePaymentDomainHash("audit-fixture", value);

test("independent audit gate rejects self-audits and never enables settlement", () => {
	const kind = PRIVATE_PAYMENT_LAUNCH_EVIDENCE[0];
	const result = evaluateIndependentPrivatePaymentAudits({
		organizationId: "org_1",
		now: "2026-07-14T10:00:00.000Z",
		evidence: [
			{
				kind,
				organizationId: "org_1",
				auditorOrganizationId: "org_1",
				auditorPrincipalId: "auditor",
				auditorKeyId: "audit-key-1",
				auditorPublicKeyHash: hash("auditor-key"),
				artifactHash: hash("artifact"),
				reportSignatureHash: hash("signature"),
				signatureVerified: true,
				status: "ACCEPTED",
				unresolvedCriticalFindings: 0,
				unresolvedHighFindings: 0,
				issuedAt: "2026-07-14T09:00:00.000Z",
			},
		],
	});
	assert.equal(result.gates[0]?.status, "FAILED");
	assert.equal(result.allIndependentAuditsReady, false);
	assert.equal(result.liveSettlementEnabled, false);
	assert.equal(result.fundingAuthority, "none");
});

test("complete independent evidence clears control gates but still cannot enable settlement", () => {
	const evidence = PRIVATE_PAYMENT_LAUNCH_EVIDENCE.map((kind, index) => ({
		kind,
		organizationId: "org_1",
		auditorOrganizationId: `independent-auditor-${index}`,
		auditorPrincipalId: `auditor:${index}`,
		auditorKeyId: `audit-key-${index}`,
		auditorPublicKeyHash: hash(`auditor-key-${index}`),
		artifactHash: hash(`artifact-${index}`),
		reportSignatureHash: hash(`signature-${index}`),
		signatureVerified: true as const,
		status: "ACCEPTED" as const,
		unresolvedCriticalFindings: 0,
		unresolvedHighFindings: 0,
		issuedAt: "2026-07-14T09:00:00.000Z",
		expiresAt: "2027-07-14T09:00:00.000Z",
	}));
	const result = evaluateIndependentPrivatePaymentAudits({
		organizationId: "org_1",
		evidence,
		now: "2026-07-14T10:00:00.000Z",
	});
	assert.equal(result.allIndependentAuditsReady, true);
	assert.equal(
		result.gates.every((gate) => gate.status === "READY"),
		true,
	);
	assert.equal(result.liveSettlementEnabled, false);
	assert.equal(result.fundingAuthority, "none");
});

test("malformed stored audit evidence is shown as failed instead of crashing evaluation", () => {
	const kind = PRIVATE_PAYMENT_LAUNCH_EVIDENCE[0];
	const result = evaluateIndependentPrivatePaymentAudits({
		organizationId: "org_1",
		now: "2026-07-14T10:00:00.000Z",
		evidence: [
			{
				kind,
				organizationId: "org_1",
				auditorOrganizationId: "independent-auditor",
				auditorPrincipalId: "auditor:lead",
				auditorKeyId: "audit-key-1",
				auditorPublicKeyHash: hash("auditor-key"),
				artifactHash: "sha256:malformed",
				reportSignatureHash: hash("signature"),
				signatureVerified: true,
				status: "ACCEPTED",
				unresolvedCriticalFindings: 0,
				unresolvedHighFindings: 0,
				issuedAt: "2026-07-14T09:00:00.000Z",
			},
		],
	});
	assert.equal(result.gates[0]?.status, "FAILED");
	assert.match(result.gates[0]?.reason ?? "", /hash is invalid/);
});
