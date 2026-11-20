import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
	type TeeAttestationReceipt,
	TeeMeasurementRegistry,
} from "../src/tee-attestation.js";
import {
	createOwnedSnpQuoteAdapter,
	type OwnedSnpAnswerReceipt,
	type OwnedSnpEvidence,
	type OwnedSnpEvidenceVerifier,
	type OwnedSnpPolicy,
	ownedSnpMeasurementHash,
	ownedSnpQuote,
	verifySignedAnswer,
} from "../src/tee-signed-answer.js";

// Two answers the Research Chat owned-snp gateway signed with one guest key,
// captured from that code. The quote inside is synthetic, so these tests show
// that the two projects agree on the format, not that any hardware was checked.
const fixture = JSON.parse(
	readFileSync(
		new URL("./fixtures/owned-snp-signed-answers.json", import.meta.url),
		"utf8",
	),
) as {
	policy: OwnedSnpPolicy;
	calls: { answer: string; receipt: OwnedSnpAnswerReceipt }[];
};
const [first, second] = fixture.calls;
const { policy } = fixture;
// Both fixture answers were signed at 2026-11-19T20:14:26Z.
const NOW = "2026-11-19T20:15:00.000Z";

const evidenceOf = (receipt: OwnedSnpAnswerReceipt): OwnedSnpEvidence => ({
	attestation: receipt.attestation,
	nonce: receipt.nonce,
	tls_key_sha256: receipt.tls_key_sha256,
	answer_key: receipt.answer_key,
});

function approvedRegistry(): TeeMeasurementRegistry {
	const registry = new TeeMeasurementRegistry();
	const measurementHash = ownedSnpMeasurementHash(policy.measurement);
	registry.register(
		{
			organizationId: "org_1",
			actorId: "alice",
			roles: ["tee_security_admin"],
		},
		{
			platform: "amd_sev_snp",
			measurementHash,
			registeredAt: "2026-11-19T19:00:00.000Z",
			validUntil: "2026-11-20T19:00:00.000Z",
		},
	);
	registry.approve(
		{
			organizationId: "org_1",
			actorId: "bob",
			roles: ["tee_measurement_approver"],
		},
		{
			platform: "amd_sev_snp",
			measurementHash,
			approvedAt: "2026-11-19T19:01:00.000Z",
		},
	);
	return registry;
}

function record(
	registry: TeeMeasurementRegistry,
	evidence: OwnedSnpEvidence,
	verifyEvidence: OwnedSnpEvidenceVerifier,
	quoted: OwnedSnpEvidence = evidence,
): Promise<TeeAttestationReceipt> {
	const quote = ownedSnpQuote({
		evidence: quoted,
		policy,
		issuedAt: "2026-11-19T20:14:00.000Z",
		expiresAt: "2026-11-19T21:14:00.000Z",
	});
	return registry.verifyQuote({
		organizationId: "org_1",
		instructionId: "answer-key-record-1",
		quote,
		expectedNonceHash: quote.nonceHash,
		expectedEphemeralPublicKeyHash: quote.ephemeralPublicKeyHash,
		verifiedAt: NOW,
		providerAdapter: createOwnedSnpQuoteAdapter({
			evidence,
			policy,
			verifyEvidence,
		}),
	});
}

test("one attestation record verifies every answer its key signed", async () => {
	const attestation = await record(
		approvedRegistry(),
		evidenceOf(first.receipt),
		async () => true,
	);
	assert.equal(attestation.platform, "amd_sev_snp");
	assert.equal(
		attestation.measurementHash,
		ownedSnpMeasurementHash(policy.measurement),
	);

	const verdict = verifySignedAnswer({
		receipt: first.receipt,
		answer: first.answer,
		attestation,
		verifiedAt: NOW,
	});
	assert.deepEqual(verdict, {
		status: "verified",
		validatorType: "tee",
		platform: "amd_sev_snp",
		attestationReceiptHash: attestation.receiptHash,
		measurementHash: attestation.measurementHash,
		answerKeyHash: attestation.ephemeralPublicKeyHash,
		requestHash: `sha256:${first.receipt.request_sha256}`,
		answerHash: `sha256:${first.receipt.answer_sha256}`,
		signedAt: "2026-11-19T20:14:26.000Z",
		verifiedAt: NOW,
	});
	// A later answer carries its own quote, but the record made from the first
	// one already covers it: same key.
	assert.notEqual(second.receipt.nonce, first.receipt.nonce);
	assert.equal(
		verifySignedAnswer({
			receipt: second.receipt,
			answer: second.answer,
			attestation,
			verifiedAt: NOW,
		}).answerHash,
		`sha256:${second.receipt.answer_sha256}`,
	);
});

test("an answer the recorded key did not sign is refused", async () => {
	const attestation = await record(
		approvedRegistry(),
		evidenceOf(first.receipt),
		async () => true,
	);
	const check = (
		overrides: Partial<Parameters<typeof verifySignedAnswer>[0]>,
	) =>
		verifySignedAnswer({
			receipt: first.receipt,
			answer: first.answer,
			attestation,
			verifiedAt: NOW,
			...overrides,
		});

	assert.throws(
		() => check({ answer: `${first.answer} ` }),
		/Answer text does not match/,
	);
	assert.throws(
		() => check({ answer: second.answer }),
		/Answer text does not match/,
	);
	assert.throws(
		() => check({ request: "some other request" }),
		/Request does not match/,
	);
	assert.throws(
		() =>
			check({
				receipt: {
					...first.receipt,
					signed_at: first.receipt.signed_at + 1,
				},
			}),
		/does not match the attested key/,
		"the signature covers the signing time",
	);
	assert.throws(
		() =>
			check({
				receipt: {
					...first.receipt,
					answer_sha256: second.receipt.answer_sha256,
				},
				answer: second.answer,
			}),
		/does not match the attested key/,
		"a signature cannot be moved onto another answer",
	);
	assert.throws(
		() => check({ receipt: { ...first.receipt, answer_key: "9c".repeat(32) } }),
		/not the key in the attestation record/,
	);
	assert.throws(
		() =>
			check({
				receipt: {
					...first.receipt,
					version: "owned-snp.answer-receipt.v0",
				} as unknown as OwnedSnpAnswerReceipt,
			}),
		/Unsupported signed-answer receipt/,
	);
	assert.throws(
		() => check({ attestation: { ...attestation, platform: "intel_tdx" } }),
		/does not cover owned SNP answers/,
	);
});

test("an answer is only good while its attestation record is", async () => {
	const attestation = await record(
		approvedRegistry(),
		evidenceOf(first.receipt),
		async () => true,
	);
	const check = (
		overrides: Partial<Parameters<typeof verifySignedAnswer>[0]>,
	) =>
		verifySignedAnswer({
			receipt: first.receipt,
			answer: first.answer,
			attestation,
			verifiedAt: NOW,
			...overrides,
		});

	assert.throws(
		() =>
			check({
				attestation: { ...attestation, expiresAt: "2026-11-19T20:14:26.000Z" },
			}),
		/signed after the attestation record expired/,
	);
	assert.throws(
		() => check({ verifiedAt: "2026-11-19T20:09:25.000Z" }),
		/signing time is in the future/,
	);
	// An answer signed while the record was valid can still be checked later.
	assert.equal(
		check({ verifiedAt: "2026-12-19T20:15:00.000Z" }).status,
		"verified",
	);
});

test("the registry records owned SNP evidence only when the evidence verifier accepts it under policy", async () => {
	const evidence = evidenceOf(first.receipt);
	const seen: unknown[] = [];
	const attestation = await record(approvedRegistry(), evidence, async (r) => {
		seen.push(r);
		return true;
	});
	assert.equal(attestation.registryStatus, "ACTIVE");
	assert.deepEqual(
		seen,
		[{ ...evidence, ...policy }],
		"the verifier gets the raw evidence and the checker's own policy",
	);

	await assert.rejects(
		record(approvedRegistry(), evidence, async () => false),
		/signature verification failed/,
	);
	// A quote that names another answer key than the evidence the adapter holds.
	let asked = false;
	await assert.rejects(
		record(
			approvedRegistry(),
			evidence,
			async () => {
				asked = true;
				return true;
			},
			{ ...evidence, answer_key: "9c".repeat(32) },
		),
		/signature verification failed/,
	);
	assert.equal(
		asked,
		false,
		"a mismatched quote never reaches the evidence verifier",
	);
	// A measurement nobody approved has no record to bind an answer key to.
	await assert.rejects(
		record(new TeeMeasurementRegistry(), evidence, async () => true),
		/not active and current/,
	);
});
