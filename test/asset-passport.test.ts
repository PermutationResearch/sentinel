import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
	type AttestationSchema,
	assertJournalBalanced,
	bindEntitlement,
	canonicalAttestationPayload,
	createAssetPassport,
	fundLoan,
	getAssetPassport,
	getEligibility,
	recordAttestation,
	registerProvider,
	serviceLoan,
	transitionAsset,
	updateEntitlementToken,
	verifyLoanJournalChain,
	verifyPassportEventChain,
} from "../src/asset-passport.js";
import {
	createShadowRecommendation,
	getShadowObservations,
	linkFundedLoanToShadow,
	recordShadowActualDecision,
	recordShadowLoanOutcome,
	verifyShadowOutcomeChain,
} from "../src/credit-shadow.js";
import {
	type CustodyComplianceCaseType,
	openComplianceCase,
	reviewComplianceCase,
} from "../src/custody-compliance.js";
import {
	COMMITTEE_ROLES,
	createCreditProposal,
	decideCreditProposal,
} from "../src/custody-governance.js";

const ORGANIZATION_ID = "org_asset_passport_test";
const BORROWER_HASH = "sha256:borrower-business-compliance";
const LENDER_HASH = "sha256:lender-business-compliance";
const SPV_HASH = "sha256:spv-business-compliance";
const TRUSTEE_HASH = "sha256:trustee-business-compliance";
const CUSTODIAN_HASH = "sha256:custodian-business-compliance";

test("custody passport requires independent signed evidence and binds all compliance cases before simulated funding", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-asset-passport-"));
	process.env.DATA_DIR = directory;
	process.env.ASSET_PASSPORT_FILE = join(directory, "asset-passports.json");
	process.env.CUSTODY_GOVERNANCE_FILE = join(directory, "governance.json");
	process.env.CUSTODY_COMPLIANCE_FILE = join(directory, "compliance.json");
	process.env.CREDIT_SHADOW_FILE = join(directory, "shadow.json");
	process.env.CUSTODY_SIMULATION_MODE = "true";
	process.env.DEV_MODE = "true";
	try {
		const trusteeKeys = generateKeyPairSync("ed25519");
		const custodianKeys = generateKeyPairSync("ed25519");
		const trustee = await registerProvider({
			organizationId: ORGANIZATION_ID,
			name: "Independent trustee and verification authority",
			roles: [
				"identity_verifier",
				"authenticator",
				"title_verifier",
				"provenance_verifier",
				"stolen_property_verifier",
				"spv_operator",
				"trustee",
				"insurer",
				"appraiser",
				"compliance_officer",
			],
			jurisdictions: ["DE"],
			publicKeyPem: trusteeKeys.publicKey
				.export({ type: "spki", format: "pem" })
				.toString(),
			complianceSubjectRefHash: TRUSTEE_HASH,
			legalEntityRefHash: "sha256:trustee-independent-legal-entity",
		});
		const custodian = await registerProvider({
			organizationId: ORGANIZATION_ID,
			name: "Independent vault and servicing authority",
			roles: ["custodian", "servicer", "authenticator", "liquidator"],
			jurisdictions: ["DE"],
			publicKeyPem: custodianKeys.publicKey
				.export({ type: "spki", format: "pem" })
				.toString(),
			complianceSubjectRefHash: CUSTODIAN_HASH,
			legalEntityRefHash: "sha256:custodian-independent-legal-entity",
		});
		const asset = await createAssetPassport({
			organizationId: ORGANIZATION_ID,
			assetClass: "high_value_art",
			jurisdiction: "DE",
			description: "Pilot artwork",
			createdBy: "user:asset-operator",
			spvComplianceRefHash: SPV_HASH,
		});
		await assert.rejects(
			recordAttestation(asset.assetId, {
				schema: "asset.identity.authenticated.v1",
				issuerProviderId: trustee.providerId,
				jurisdiction: "US-FL",
				claims: {
					assetIdentityRefHash: "sha256:cross-jurisdiction",
					authenticated: true,
				},
				evidence: [{ hash: "sha256:cross-jurisdiction-evidence" }],
				issuedAt: new Date().toISOString(),
				expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
				signature: "invalid",
			}),
			/jurisdiction must match/,
		);

		const clearCases = async (
			subjectType: "borrower" | "lender" | "provider" | "spv",
			subjectRefHash: string,
			caseTypes: CustodyComplianceCaseType[],
		) => {
			const ids: string[] = [];
			for (const caseType of caseTypes) {
				const complianceCase = await openComplianceCase({
					organizationId: ORGANIZATION_ID,
					subjectType,
					subjectRefHash,
					jurisdiction: "DE",
					caseType,
				});
				await reviewComplianceCase(complianceCase.caseId, {
					decision: "clear",
					reviewerRef: `user:${caseType}:reviewer-one`,
					resultHash: `sha256:${caseType}-result`,
				});
				await reviewComplianceCase(complianceCase.caseId, {
					decision: "clear",
					reviewerRef: `user:${caseType}:reviewer-two`,
					resultHash: `sha256:${caseType}-result`,
				});
				ids.push(complianceCase.caseId);
			}
			return ids;
		};
		const expectedCaseIds = (
			await Promise.all([
				clearCases("borrower", BORROWER_HASH, [
					"kyb",
					"beneficial_ownership",
					"sanctions",
					"source_of_funds",
					"source_of_asset",
				]),
				clearCases("lender", LENDER_HASH, [
					"kyb",
					"sanctions",
					"source_of_funds",
				]),
				clearCases("spv", SPV_HASH, ["kyb", "sanctions"]),
				clearCases("provider", TRUSTEE_HASH, ["kyb", "sanctions"]),
				clearCases("provider", CUSTODIAN_HASH, ["kyb", "sanctions"]),
			])
		).flat();

		let proposal = await createCreditProposal({
			organizationId: ORGANIZATION_ID,
			assetId: asset.assetId,
			borrowerRef: "borrower-a",
			borrowerComplianceRefHash: BORROWER_HASH,
			beneficialOwnerComplianceRefHashes: [],
			borrowerType: "business",
			requestedPrincipalCents: 300_000,
			aprBps: 1_200,
			originationFeeCents: 0,
			scheduledPaymentCount: 1,
			currency: "EUR",
			durationDays: 30,
			jurisdiction: "DE",
			proposedBy: "user:originator-one",
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		});
		for (const [index, role] of COMMITTEE_ROLES.entries()) {
			proposal = await decideCreditProposal(proposal.proposalId, {
				role,
				actorRef: `user:committee-${index}`,
				decision: "approve",
			});
		}

		const attest = async (
			schema: AttestationSchema,
			claims: Record<string, unknown>,
			issuer = trustee,
			keys = trusteeKeys,
		) => {
			const input = {
				schema,
				issuerProviderId: issuer.providerId,
				jurisdiction: "DE",
				claims,
				evidence: [{ hash: `sha256:evidence-${schema}-${issuer.providerId}` }],
				issuedAt: new Date().toISOString(),
				expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
				signature: "",
			};
			input.signature = sign(
				null,
				Buffer.from(canonicalAttestationPayload(input, asset.assetId)),
				keys.privateKey,
			).toString("base64");
			return recordAttestation(asset.assetId, input);
		};

		await assert.rejects(
			fundLoan({
				assetId: asset.assetId,
				principalCents: 300_000,
				currency: "EUR",
				lenderRef: "lender-a",
				lenderComplianceRefHash: LENDER_HASH,
				borrowerRef: "borrower-a",
				committeeProposalId: proposal.proposalId,
				idempotencyKey: "too-early",
				actorRef: "user:funding-officer",
			}),
			/entitlement binding are required/,
		);

		await attest("asset.identity.authenticated.v1", {
			assetIdentityRefHash: "sha256:asset-identity",
			authenticated: true,
		});
		await transitionAsset(asset.assetId, "IDENTITY_VERIFIED", {
			actorRef: "user:operator",
			reason: "verified",
		});
		await transitionAsset(asset.assetId, "AUTHENTICATED", {
			actorRef: "user:operator",
			reason: "authenticated",
		});
		await attest("asset.title.cleared.v1", {
			titleRefHash: "sha256:title-record",
			lienSearchRefHash: "sha256:lien-search",
			titleClear: true,
			lienClear: true,
		});
		await attest("asset.provenance.verified.v1", {
			provenanceRefHash: "sha256:provenance",
			verified: true,
		});
		await attest("asset.stolen-check.cleared.v1", {
			stolenPropertySearchRefHash: "sha256:stolen-search",
			clear: true,
		});
		await transitionAsset(asset.assetId, "TITLE_CLEARED", {
			actorRef: "user:operator",
			reason: "title cleared",
		});
		await attest("asset.ownership.transferred.v1", {
			transferInstrumentRefHash: "sha256:transfer-instrument",
			spvRefHash: "sha256:spv-record",
			completed: true,
			bankruptcyRemote: true,
		});
		await transitionAsset(asset.assetId, "SPV_OWNED", {
			actorRef: "user:operator",
			reason: "SPV transfer",
		});
		await attest(
			"asset.custody.accepted.v1",
			{
				vaultReceiptRefHash: "sha256:vault-receipt",
				custodyRegisterRefHash: "sha256:custody-register",
				accepted: true,
				physicalPossession: true,
			},
			custodian,
			custodianKeys,
		);
		await attest(
			"asset.condition.recorded.v1",
			{ conditionReportRefHash: "sha256:condition-report", recorded: true },
			custodian,
			custodianKeys,
		);
		await transitionAsset(asset.assetId, "CUSTODY_ACCEPTED", {
			actorRef: "user:operator",
			reason: "vault receipt",
		});
		await attest("asset.insurance.active.v1", {
			policyRefHash: "sha256:insurance-policy",
			active: true,
			coverageCents: 1_000_000,
		});
		await transitionAsset(asset.assetId, "INSURED", {
			actorRef: "user:operator",
			reason: "insurance active",
		});
		await attest("asset.valuation.completed.v1", {
			appraisalRefHash: "sha256:independent-appraisal",
			marketValueCents: 1_000_000,
			liquidityHaircutBps: 7_000,
			conditionFactorBps: 10_000,
			saleCostsCents: 50_000,
		});
		await transitionAsset(asset.assetId, "APPRAISED", {
			actorRef: "user:operator",
			reason: "appraised",
		});
		const entitlementClaims = {
			legalAgreementRefHash: "sha256:legal-agreement",
			custodianWithdrawalRegisterRefHash: "sha256:withdrawal-register",
			acknowledged: true,
		};
		await attest("asset.entitlement.bound.v1", entitlementClaims);
		await attest(
			"asset.entitlement.bound.v1",
			entitlementClaims,
			custodian,
			custodianKeys,
		);
		await assert.rejects(
			bindEntitlement(asset.assetId, {
				legalAgreementRefHash: entitlementClaims.legalAgreementRefHash,
				custodianWithdrawalRegisterRefHash:
					entitlementClaims.custodianWithdrawalRegisterRefHash,
				trusteeProviderId: trustee.providerId,
				custodianProviderId: trustee.providerId,
			}),
			/distinct active trustee and custodian/,
		);
		await bindEntitlement(asset.assetId, {
			legalAgreementRefHash: entitlementClaims.legalAgreementRefHash,
			custodianWithdrawalRegisterRefHash:
				entitlementClaims.custodianWithdrawalRegisterRefHash,
			trusteeProviderId: trustee.providerId,
			custodianProviderId: custodian.providerId,
		});
		await transitionAsset(asset.assetId, "ENTITLEMENT_BOUND", {
			actorRef: "user:operator",
			reason: "countersigned",
		});
		const escrowClaims = {
			chainId: 11_155_111,
			blockNumber: 123_456,
			blockHash: `0x${"a".repeat(64)}`,
			contractAddress: "0x1111111111111111111111111111111111111111",
			contractCodeHash: `0x${"b".repeat(64)}`,
			escrowContractAddress: "0x2222222222222222222222222222222222222222",
			tokenId: "1",
			escrowReference: "sha256:escrow-reference",
			verificationRefHash: "sha256:onchain-verification",
			tokenExists: true,
			escrowed: true,
			escrowOwnerMatches: true,
		};
		await assert.rejects(
			updateEntitlementToken(asset.assetId, {
				chainId: escrowClaims.chainId,
				contractAddress: escrowClaims.contractAddress,
				tokenId: escrowClaims.tokenId,
				escrowReference: escrowClaims.escrowReference,
			}),
			/matching trustee and custodian attestations/,
		);
		await attest("asset.entitlement.escrow-verified.v1", escrowClaims);
		await attest(
			"asset.entitlement.escrow-verified.v1",
			escrowClaims,
			custodian,
			custodianKeys,
		);
		await updateEntitlementToken(asset.assetId, {
			chainId: escrowClaims.chainId,
			contractAddress: escrowClaims.contractAddress,
			tokenId: escrowClaims.tokenId,
			escrowReference: escrowClaims.escrowReference,
		});
		await transitionAsset(asset.assetId, "TOKENIZED", {
			actorRef: "user:operator",
			reason: "verified escrow",
		});
		await attest("asset.compliance.cleared.v1", {
			resultHash: "sha256:asset-compliance",
			cleared: true,
		});
		await transitionAsset(asset.assetId, "ELIGIBLE", {
			actorRef: "user:operator",
			reason: "policy checks passed",
		});
		await transitionAsset(asset.assetId, "PLEDGED", {
			actorRef: "user:operator",
			reason: "escrow confirmed",
		});
		await assert.rejects(
			transitionAsset(asset.assetId, "FUNDED", {
				actorRef: "user:operator",
				reason: "attempted generic funding",
			}),
			/funding or servicing commands/,
		);
		const shadow = await createShadowRecommendation({
			proposalId: proposal.proposalId,
		});
		assert.equal(shadow.recommendation.candidates.length, 1);
		assert.match(
			shadow.recommendation.candidates[0].policyAssertions.join(" "),
			/committee-proposal:/,
		);
		const actualDecision = await recordShadowActualDecision(
			shadow.recommendation.recommendationId,
			{
				decision: "approved",
				selectedOfferId: shadow.recommendation.candidates[0].offerId,
				source: "committee",
				decidedBy: "user:credit-officer",
			},
		);
		assert.equal(actualDecision.behaviorProbability, null);
		assert.equal(actualDecision.opeEligible, false);

		const eligibility = getEligibility(asset.assetId);
		assert.equal(eligibility.eligible, true);
		assert.equal(eligibility.valuation?.maximumPrincipalCents, 325_000);
		const funded = await fundLoan({
			assetId: asset.assetId,
			principalCents: 300_000,
			currency: "EUR",
			lenderRef: "lender-a",
			lenderComplianceRefHash: LENDER_HASH,
			borrowerRef: "borrower-a",
			borrowerType: "business",
			committeeProposalId: proposal.proposalId,
			idempotencyKey: "fund-1",
			externalSettlementRef: "simulation:funding-1",
			actorRef: "user:funding-officer",
		});
		assertJournalBalanced(funded.journal);
		assert.deepEqual(
			new Set(funded.loan.complianceCaseIds),
			new Set(expectedCaseIds),
		);
		assert.match(funded.loan.fundingEvidenceHash, /^[a-f0-9]{64}$/);
		assert.equal(getAssetPassport(asset.assetId)?.state, "FUNDED");
		const shadowLink = await linkFundedLoanToShadow(
			proposal.proposalId,
			funded.loan,
		);
		assert.equal(shadowLink?.decisionId, actualDecision.decisionId);
		assert.equal(
			(await recordShadowLoanOutcome(funded.loan))?.stage,
			"provisional",
		);

		const partialRepayment = await serviceLoan({
			loanId: funded.loan.loanId,
			command: "repay",
			amountCents: 50_000,
			idempotencyKey: "repay-1",
			externalSettlementRef: "simulation:repayment-1",
			actorRef: "user:servicer",
		});
		assertJournalBalanced(partialRepayment.journal);
		assert.equal(partialRepayment.loan.remainingPrincipalCents, 250_000);
		await assert.rejects(
			serviceLoan({
				loanId: funded.loan.loanId,
				command: "default",
				idempotencyKey: "default-too-early",
				actorRef: "user:servicer",
			}),
			/distinct servicer and trustee providers/,
		);
		const defaultClaims = {
			loanId: funded.loan.loanId,
			instructionRefHash: "sha256:default-instruction",
			authorized: true,
		};
		await attest("asset.default.authorized.v1", defaultClaims);
		await attest(
			"asset.default.authorized.v1",
			defaultClaims,
			custodian,
			custodianKeys,
		);
		const defaulted = await serviceLoan({
			loanId: funded.loan.loanId,
			command: "default",
			idempotencyKey: "default-1",
			actorRef: "user:servicer",
		});
		assertJournalBalanced(defaulted.journal);
		assert.equal(defaulted.loan.defaultedPrincipalCents, 250_000);
		assert.equal(getAssetPassport(asset.assetId)?.state, "DEFAULTED");
		const recovery = await serviceLoan({
			loanId: funded.loan.loanId,
			command: "recover",
			amountCents: 250_000,
			idempotencyKey: "recovery-1",
			externalSettlementRef: "simulation:recovery-1",
			actorRef: "user:servicer",
		});
		assertJournalBalanced(recovery.journal);
		assert.equal(recovery.loan.status, "recovered");
		assert.equal(verifyPassportEventChain(asset.assetId), true);
		assert.equal(verifyLoanJournalChain(funded.loan.loanId), true);
		const finalOutcome = await recordShadowLoanOutcome(recovery.loan);
		const duplicateFinal = await recordShadowLoanOutcome(recovery.loan);
		assert.equal(finalOutcome?.stage, "final");
		assert.equal(duplicateFinal?.outcomeId, finalOutcome?.outcomeId);
		assert.equal(finalOutcome?.cashInflowsCents, 300_000);
		assert.equal(finalOutcome?.cashOutflowsCents, 300_000);
		assert.equal(finalOutcome?.netEconomicCents, 0);
		assert.equal(verifyShadowOutcomeChain(), true);
		assert.equal(getShadowObservations(ORGANIZATION_ID).length, 0);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		for (const key of [
			"DATA_DIR",
			"ASSET_PASSPORT_FILE",
			"CUSTODY_GOVERNANCE_FILE",
			"CUSTODY_COMPLIANCE_FILE",
			"CREDIT_SHADOW_FILE",
			"CUSTODY_SIMULATION_MODE",
			"DEV_MODE",
		])
			delete process.env[key];
	}
});
