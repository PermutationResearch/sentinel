import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";
import type { Loan, SignedAttestation } from "../src/asset-passport.js";
import type { CustodyComplianceCase } from "../src/custody-compliance.js";
import {
	issueComplianceMinimalClaim,
	issueCustodyMinimalClaim,
	issueRepaymentMinimalClaim,
	issueTitleMinimalClaim,
	MINIMAL_CLAIMS_POSTGRES_DDL,
	MinimalClaimIssuer,
	verifyMinimalClaim,
} from "../src/privacy/minimal-claims.js";
import { derivePairwiseSubjectReference } from "../src/privacy/subject-reference.js";

function issuer() {
	const keys = generateKeyPairSync("ed25519");
	return new MinimalClaimIssuer({
		issuerId: "reputation-api:claims",
		keyId: "claims-2026-01",
		privateKeyPem: keys.privateKey
			.export({ type: "pkcs8", format: "pem" })
			.toString(),
		publicKeyPem: keys.publicKey
			.export({ type: "spki", format: "pem" })
			.toString(),
	});
}

const revocations = {
	revoked: new Set<string>(),
	async isRevoked(
		_organizationId: string,
		_principalId: string,
		claimId: string,
	) {
		return this.revoked.has(claimId);
	},
};

function complianceCase(
	caseType: "kyc" | "sanctions" = "kyc",
): CustodyComplianceCase {
	return {
		caseId: `compliance_${caseType}_raw-source-id`,
		organizationId: "org_claim_alpha",
		subjectType: "borrower",
		subjectRefHash: derivePairwiseSubjectReference({
			organizationId: "org_claim_alpha",
			context: "regulatory_compliance",
			subjectId: "person:alice-private-id",
		}),
		jurisdiction: "DE",
		caseType,
		status: "cleared",
		providerRef: "provider-case-secret-123",
		resultHash: `sha256:${"a".repeat(64)}`,
		reasonCodes: [],
		reviewerOne: "reviewer:one",
		reviewerTwo: "reviewer:two",
		expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		createdAt: new Date(Date.now() - 86_400_000).toISOString(),
		updatedAt: new Date().toISOString(),
	};
}

test("cleared dual-reviewed KYC becomes an audience-bound minimal claim", async () => {
	const claimIssuer = issuer();
	const source = complianceCase();
	const claim = issueComplianceMinimalClaim({
		issuer: claimIssuer,
		complianceCase: source,
		purpose: "credit_underwriting",
		verificationPolicy: "compliance-dual-review-v1",
	});
	assert.equal(claim.payload.claimType, "identity.kyc.satisfied.v1");
	assert.deepEqual(claim.payload.value, { result: "satisfied" });
	assert.notEqual(claim.payload.subjectRef, source.subjectRefHash);
	const serialized = JSON.stringify(claim);
	assert.equal(serialized.includes(source.caseId), false);
	assert.equal(serialized.includes(source.providerRef as string), false);
	assert.equal(serialized.includes("reviewer:one"), false);
	assert.equal(
		(
			await verifyMinimalClaim({
				claim,
				issuer: claimIssuer,
				audienceOrganizationId: "org_claim_alpha",
				purpose: "credit_underwriting",
				principalId: "user:underwriter",
				revocations,
			})
		).valid,
		true,
	);
});

test("minimal claims reject audience reuse, alternate purposes, tampering, and revocation", async () => {
	const claimIssuer = issuer();
	const claim = issueComplianceMinimalClaim({
		issuer: claimIssuer,
		complianceCase: complianceCase("sanctions"),
		purpose: "regulatory_compliance",
		verificationPolicy: "sanctions-dual-review-v1",
	});
	assert.equal(
		(
			await verifyMinimalClaim({
				claim,
				issuer: claimIssuer,
				audienceOrganizationId: "org_claim_beta",
				purpose: "regulatory_compliance",
				principalId: "user:compliance",
				revocations,
			})
		).reason,
		"audience_mismatch",
	);
	assert.equal(
		(
			await verifyMinimalClaim({
				claim,
				issuer: claimIssuer,
				audienceOrganizationId: "org_claim_alpha",
				purpose: "credit_underwriting",
				principalId: "user:underwriter",
				revocations,
			})
		).reason,
		"purpose_mismatch",
	);
	claim.payload.jurisdiction = "US";
	assert.equal(claimIssuer.verifySignature(claim), false);
	claim.payload.jurisdiction = "DE";
	revocations.revoked.add(claim.payload.claimId);
	assert.equal(
		(
			await verifyMinimalClaim({
				claim,
				issuer: claimIssuer,
				audienceOrganizationId: "org_claim_alpha",
				purpose: "regulatory_compliance",
				principalId: "user:compliance",
				revocations,
			})
		).reason,
		"revoked",
	);
	revocations.revoked.clear();
});

function attestation(
	schema: "asset.custody.accepted.v1" | "asset.title.cleared.v1",
): SignedAttestation {
	return {
		attestationId: `attestation_${schema}`,
		assetId: "asset_private_inventory_id",
		schema,
		issuerProviderId: "provider_verified",
		jurisdiction: "DE",
		claims: { rawLocation: "vault bay 14", ownerName: "Alice" },
		evidence: [{ hash: `sha256:${"b".repeat(64)}` }],
		issuedAt: new Date().toISOString(),
		expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		signature: "provider-signature-not-forwarded",
		verifiedAt: new Date().toISOString(),
	};
}

test("custody and title claims omit raw attestation claims and locations", () => {
	const claimIssuer = issuer();
	const custody = issueCustodyMinimalClaim({
		issuer: claimIssuer,
		organizationId: "org_claim_alpha",
		assetId: "asset_private_inventory_id",
		attestation: attestation("asset.custody.accepted.v1"),
		verificationPolicy: "custody-provider-signature-v1",
	});
	const title = issueTitleMinimalClaim({
		issuer: claimIssuer,
		organizationId: "org_claim_alpha",
		assetId: "asset_private_inventory_id",
		attestation: attestation("asset.title.cleared.v1"),
		verificationPolicy: "title-provider-signature-v1",
	});
	assert.deepEqual(custody.payload.value, { result: "controlled" });
	assert.deepEqual(title.payload.value, { result: "clear" });
	assert.equal(JSON.stringify(custody).includes("vault bay 14"), false);
	assert.equal(JSON.stringify(title).includes("Alice"), false);
	assert.notEqual(custody.payload.subjectRef, title.payload.subjectRef);
});

test("terminal loan becomes a banded repayment claim without amounts or loan identifiers", () => {
	const claimIssuer = issuer();
	const borrowerRef = derivePairwiseSubjectReference({
		organizationId: "org_claim_alpha",
		context: "loan_servicing",
		subjectId: "borrower-private-id",
	});
	const loan = {
		loanId: "loan_private_123",
		organizationId: "org_claim_alpha",
		borrowerRef,
		principalCents: 100_000,
		remainingPrincipalCents: 0,
		recoveredCents: 0,
		writtenOffCents: 0,
		realizedLossCents: 0,
		durationDays: 30,
		status: "repaid",
		paymentSchedule: [{ status: "paid" }],
		fundingEvidence: { jurisdiction: "DE" },
		fundingEvidenceHash: `sha256:${"c".repeat(64)}`,
		complianceCaseIds: ["private-case-id"],
	} as unknown as Loan;
	const claim = issueRepaymentMinimalClaim({
		issuer: claimIssuer,
		loan,
		verificationPolicy: "terminal-cashflow-reconciliation-v1",
	});
	assert.deepEqual(claim.payload.value, {
		outcome: "repaid_on_time",
		recoveryBand: "100_percent",
		durationBand: "up_to_30_days",
	});
	const serialized = JSON.stringify(claim);
	assert.equal(serialized.includes("100000"), false);
	assert.equal(serialized.includes("loan_private_123"), false);
	assert.equal(serialized.includes("private-case-id"), false);
	assert.notEqual(claim.payload.subjectRef, borrowerRef);
});

test("minimal claim registry is RLS-scoped, revocable, and append-only", () => {
	assert.match(MINIMAL_CLAIMS_POSTGRES_DDL, /organization_id TEXT NOT NULL/);
	assert.match(MINIMAL_CLAIMS_POSTGRES_DDL, /FORCE ROW LEVEL SECURITY/);
	assert.match(
		MINIMAL_CLAIMS_POSTGRES_DDL,
		/minimal claim registry is append-only/,
	);
	assert.match(
		MINIMAL_CLAIMS_POSTGRES_DDL,
		/privacy_minimal_claim_revocations/,
	);
	assert.match(MINIMAL_CLAIMS_POSTGRES_DDL, /subject_ref ~ '\^psr1_/);
});
