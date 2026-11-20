import assert from "node:assert/strict";
import test from "node:test";
import { privatePaymentDomainHash } from "../src/private-payment-crypto.js";
import {
	TeeMeasurementRegistry,
	type TeeQuoteProviderAdapter,
} from "../src/tee-attestation.js";

const hash = (value: string) => privatePaymentDomainHash("tee-fixture", value);

test("TEE registry enforces dual control, quote binding, TCB freshness, and replay prevention", async () => {
	const registry = new TeeMeasurementRegistry();
	const admin = {
		organizationId: "org_1",
		actorId: "alice",
		roles: ["tee_security_admin"] as const,
	};
	const approver = {
		organizationId: "org_1",
		actorId: "bob",
		roles: ["tee_measurement_approver"] as const,
	};
	const measurementHash = hash("measurement");
	registry.register(admin, {
		platform: "intel_tdx",
		measurementHash,
		registeredAt: "2026-07-14T10:00:00.000Z",
		validUntil: "2026-07-15T10:00:00.000Z",
	});
	assert.throws(
		() =>
			registry.approve(
				{ ...approver, actorId: "alice" },
				{
					platform: "intel_tdx",
					measurementHash,
					approvedAt: "2026-07-14T10:01:00.000Z",
				},
			),
		/different actors/,
	);
	registry.approve(approver, {
		platform: "intel_tdx",
		measurementHash,
		approvedAt: "2026-07-14T10:01:00.000Z",
	});
	const quote = {
		provider: "fixture-verifier",
		platform: "intel_tdx" as const,
		measurementHash,
		quoteHash: hash("quote"),
		nonceHash: hash("nonce"),
		ephemeralPublicKeyHash: hash("ephemeral-key"),
		issuedAt: "2026-07-14T10:02:00.000Z",
		expiresAt: "2026-07-14T10:07:00.000Z",
		tcbStatus: "current" as const,
		signature: "fixture-signature",
	};
	const providerAdapter: TeeQuoteProviderAdapter = {
		provider: "fixture-verifier",
		verifyQuoteSignature: async (candidate) =>
			candidate.signature === "fixture-signature",
	};
	const verify = () =>
		registry.verifyQuote({
			organizationId: "org_1",
			instructionId: "ppi_1",
			quote,
			expectedNonceHash: quote.nonceHash,
			expectedEphemeralPublicKeyHash: quote.ephemeralPublicKeyHash,
			verifiedAt: "2026-07-14T10:03:00.000Z",
			providerAdapter,
		});
	const receipt = await verify();
	assert.equal(receipt.registryStatus, "ACTIVE");
	assert.equal(receipt.liveSettlementEnabled, false);
	await assert.rejects(verify, /already consumed/);
	await assert.rejects(
		() =>
			registry.verifyQuote({
				organizationId: "org_1",
				instructionId: "ppi_other",
				quote,
				expectedNonceHash: quote.nonceHash,
				expectedEphemeralPublicKeyHash: quote.ephemeralPublicKeyHash,
				verifiedAt: "2026-07-14T10:03:00.000Z",
				providerAdapter,
			}),
		/already consumed/,
	);
});
