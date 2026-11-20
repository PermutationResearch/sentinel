import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
	canonicalAttestationPayload,
	createAssetPassport,
	getEligibility,
	recordAttestation,
	registerProvider,
} from "../src/asset-passport.js";
import {
	approveCustodyPolicy,
	createCustodyPolicyDraft,
	getActiveCustodyPolicy,
	listCustodyPolicies,
} from "../src/custody-policy.js";

test("custody policies enforce dual control, valuation limits, and lane retirement", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-custody-policy-"));
	process.env.ASSET_PASSPORT_FILE = join(directory, "assets.json");
	process.env.CUSTODY_POLICY_FILE = join(directory, "policies.json");
	try {
		const keys = generateKeyPairSync("ed25519");
		const provider = await registerProvider({
			organizationId: "org_policy_test",
			name: "Independent art appraiser",
			roles: ["appraiser"],
			jurisdictions: ["DE"],
			publicKeyPem: keys.publicKey
				.export({ type: "spki", format: "pem" })
				.toString(),
			complianceSubjectRefHash: "sha256:policy-appraiser-kyb",
			legalEntityRefHash: "sha256:policy-appraiser-entity",
		});
		const asset = await createAssetPassport({
			organizationId: "org_policy_test",
			assetClass: "high_value_art",
			jurisdiction: "DE",
			description: "Policy valuation test artwork",
			createdBy: "test:operator",
			spvComplianceRefHash: "sha256:policy-spv",
		});
		const attestation = {
			schema: "asset.valuation.completed.v1" as const,
			issuerProviderId: provider.providerId,
			jurisdiction: "DE",
			claims: {
				appraisalRefHash: "sha256:independent-appraisal",
				marketValueCents: 1_000_000,
			},
			evidence: [{ hash: "sha256:independent-appraisal" }],
			issuedAt: new Date().toISOString(),
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
			signature: "",
		};
		attestation.signature = sign(
			null,
			Buffer.from(canonicalAttestationPayload(attestation, asset.assetId)),
			keys.privateKey,
		).toString("base64");
		await recordAttestation(asset.assetId, attestation);
		assert.equal(
			getEligibility(asset.assetId).valuation?.maximumPrincipalCents,
			350_000,
		);

		const selfApprovedDraft = await createCustodyPolicyDraft({
			organizationId: "org_policy_test",
			version: "de-art-invalid",
			assetClass: "high_value_art",
			jurisdiction: "DE",
			advanceRateBps: 4_000,
			liquidityFactorBps: 6_000,
			maxDurationDays: 45,
			maxPrincipalCents: 10_000_000,
			createdBy: "risk:one",
		});
		await assert.rejects(
			approveCustodyPolicy(selfApprovedDraft.policyId, "risk:one"),
			/second authenticated principal/,
		);

		const secondDraft = await createCustodyPolicyDraft({
			organizationId: "org_policy_test",
			version: "de-art-conservative-v2",
			assetClass: "high_value_art",
			jurisdiction: "DE",
			advanceRateBps: 3_000,
			liquidityFactorBps: 5_000,
			maxDurationDays: 30,
			maxPrincipalCents: 1_000_000,
			createdBy: "risk:one",
		});
		const second = await approveCustodyPolicy(
			secondDraft.policyId,
			"legal:one",
		);
		assert.equal(
			getActiveCustodyPolicy("high_value_art", "DE", "org_policy_test")
				.policyId,
			second.policyId,
		);
		const valuation = getEligibility(asset.assetId).valuation;
		assert.equal(valuation?.policyVersion, "de-art-conservative-v2");
		assert.equal(valuation?.liquidityHaircutBps, 5_000);
		assert.equal(valuation?.advanceRateBps, 3_000);
		assert.equal(valuation?.maximumPrincipalCents, 150_000);
		assert.equal(
			listCustodyPolicies().find(
				(policy) => policy.policyId === "policy_de_art_v1",
			)?.status,
			"retired",
		);

		const thirdDraft = await createCustodyPolicyDraft({
			organizationId: "org_policy_test",
			version: "de-art-v3",
			assetClass: "high_value_art",
			jurisdiction: "DE",
			advanceRateBps: 3_500,
			liquidityFactorBps: 5_500,
			maxDurationDays: 30,
			maxPrincipalCents: 800_000,
			createdBy: "risk:two",
		});
		const third = await approveCustodyPolicy(thirdDraft.policyId, "legal:two");
		const policies = listCustodyPolicies("org_policy_test");
		assert.equal(
			policies.find((policy) => policy.policyId === second.policyId)?.status,
			"retired",
		);
		assert.equal(
			policies.find((policy) => policy.policyId === third.policyId)?.status,
			"active",
		);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		delete process.env.ASSET_PASSPORT_FILE;
		delete process.env.CUSTODY_POLICY_FILE;
	}
});
