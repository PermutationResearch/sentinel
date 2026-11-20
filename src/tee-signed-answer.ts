import { createHash, createPublicKey, verify } from "node:crypto";
import type { PrivatePaymentHash } from "./private-payment-crypto.js";
import type {
	TeeAttestationReceipt,
	TeeQuote,
	TeeQuoteProviderAdapter,
} from "./tee-attestation.js";

// Answers signed inside an AMD SEV-SNP guest, in the wire format the Research
// Chat owned-snp gateway produces (`owned-snp.answer-receipt.v1`).
//
// Two steps, matching the registry's existing split:
//   1. The hardware evidence becomes a `TeeQuote`, and `TeeMeasurementRegistry
//      .verifyQuote` turns it into a `TeeAttestationReceipt`: approved
//      measurement, answer-key hash, expiry. That receipt is the record.
//   2. `verifySignedAnswer` checks any number of answers against that record.
//
// Nothing here verifies an AMD signature. The caller supplies the evidence
// verifier (the separately built go-sev-guest program); without a real one the
// result says nothing about hardware.

export const OWNED_SNP_PROVIDER = "owned-snp-go-sev-guest";
export const OWNED_SNP_RECEIPT_VERSION = "owned-snp.answer-receipt.v1";
const OWNED_SNP_SCOPE = "amd-sev-snp-cpu";
const ANSWER_DOMAIN = Buffer.from("owned-snp-answer-v1\0");
// DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32-byte key follows.
const ED25519_SPKI = Buffer.from("302a300506032b6570032100", "hex");
/** How far ahead of the checker's clock a guest's signing time may be. */
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

export type OwnedSnpEvidence = {
	/** Base64 `sevsnp.Attestation` protobuf, including the AMD chain. */
	attestation: string;
	nonce: string;
	tls_key_sha256: string;
	/** The guest's Ed25519 answer-signing public key, 32 bytes of hex. */
	answer_key: string;
};

export type OwnedSnpPolicy = {
	/** Owner-approved 48-byte launch measurement, hex. */
	measurement: string;
	minimum_tcb: string;
	minimum_launch_tcb: string;
};

export type OwnedSnpAnswerReceipt = OwnedSnpEvidence & {
	version: typeof OWNED_SNP_RECEIPT_VERSION;
	scope: typeof OWNED_SNP_SCOPE;
	/** Informational. The checker's own policy and record decide. */
	measurement: string;
	request_sha256: string;
	answer_sha256: string;
	/** The guest's clock, in seconds. Signed, but not independently timed. */
	signed_at: number;
	signature: string;
};

/** Resolves true only when the hardware evidence satisfies the policy. */
export type OwnedSnpEvidenceVerifier = (
	request: OwnedSnpEvidence & OwnedSnpPolicy,
) => Promise<boolean>;

export type SignedAnswerVerification = {
	status: "verified";
	validatorType: "tee";
	platform: "amd_sev_snp";
	attestationReceiptHash: PrivatePaymentHash;
	measurementHash: PrivatePaymentHash;
	answerKeyHash: PrivatePaymentHash;
	requestHash: PrivatePaymentHash;
	answerHash: PrivatePaymentHash;
	signedAt: string;
	verifiedAt: string;
};

function hexBytes(value: unknown, bytes: number, field: string): Buffer {
	if (
		typeof value !== "string" ||
		value.length !== bytes * 2 ||
		!/^[a-f0-9]+$/.test(value)
	)
		throw new Error(`${field} must be ${bytes} bytes of lowercase hex`);
	return Buffer.from(value, "hex");
}

function sha256(data: Buffer | string): PrivatePaymentHash {
	return `sha256:${createHash("sha256").update(data).digest("hex")}`;
}

function validTime(value: string, field: string): number {
	const parsed = Date.parse(value);
	if (!Number.isFinite(parsed))
		throw new Error(`${field} must be an ISO timestamp`);
	return parsed;
}

/** The registry's hash of an owned-SNP launch measurement. */
export function ownedSnpMeasurementHash(
	measurement: string,
): PrivatePaymentHash {
	return sha256(hexBytes(measurement, 48, "measurement"));
}

/** The registry's hash of a guest answer key. */
export function ownedSnpAnswerKeyHash(answerKey: string): PrivatePaymentHash {
	return sha256(hexBytes(answerKey, 32, "answer_key"));
}

/**
 * Describe owned-SNP evidence as a registry quote. The measurement comes from
 * the checker's policy, never from the evidence, and `tcbStatus` is "current"
 * because the adapter's verifier enforces the policy's TCB floors.
 */
export function ownedSnpQuote(input: {
	evidence: OwnedSnpEvidence;
	policy: OwnedSnpPolicy;
	issuedAt: string;
	expiresAt: string;
}): TeeQuote {
	const { evidence, policy } = input;
	if (
		typeof evidence.attestation !== "string" ||
		!/^[A-Za-z0-9+/]+={0,2}$/.test(evidence.attestation)
	)
		throw new Error("attestation must be base64");
	hexBytes(evidence.tls_key_sha256, 32, "tls_key_sha256");
	return {
		provider: OWNED_SNP_PROVIDER,
		platform: "amd_sev_snp",
		measurementHash: ownedSnpMeasurementHash(policy.measurement),
		quoteHash: sha256(Buffer.from(evidence.attestation, "base64")),
		nonceHash: sha256(hexBytes(evidence.nonce, 32, "nonce")),
		ephemeralPublicKeyHash: ownedSnpAnswerKeyHash(evidence.answer_key),
		issuedAt: input.issuedAt,
		expiresAt: input.expiresAt,
		tcbStatus: "current",
		signature: evidence.attestation,
	};
}

/**
 * A registry adapter for one piece of owned-SNP evidence. It accepts a quote
 * only if every field matches that evidence and the caller's evidence verifier
 * accepts it under the policy.
 */
export function createOwnedSnpQuoteAdapter(input: {
	evidence: OwnedSnpEvidence;
	policy: OwnedSnpPolicy;
	verifyEvidence: OwnedSnpEvidenceVerifier;
}): TeeQuoteProviderAdapter {
	return {
		provider: OWNED_SNP_PROVIDER,
		async verifyQuoteSignature(quote) {
			const expected = ownedSnpQuote({
				evidence: input.evidence,
				policy: input.policy,
				issuedAt: quote.issuedAt,
				expiresAt: quote.expiresAt,
			});
			for (const field of Object.keys(expected) as (keyof TeeQuote)[])
				if (quote[field] !== expected[field]) return false;
			return (
				(await input.verifyEvidence({ ...input.evidence, ...input.policy })) ===
				true
			);
		},
	};
}

/**
 * Check one signed answer against a record the registry already issued. The
 * record is a snapshot: a measurement revoked after it was issued is not
 * re-checked here.
 */
export function verifySignedAnswer(input: {
	receipt: OwnedSnpAnswerReceipt;
	answer: string;
	/** The exact request body, to also confirm which request was answered. */
	request?: string;
	attestation: TeeAttestationReceipt;
	verifiedAt: string;
}): SignedAnswerVerification {
	const { receipt, attestation } = input;
	if (
		receipt.version !== OWNED_SNP_RECEIPT_VERSION ||
		receipt.scope !== OWNED_SNP_SCOPE
	)
		throw new Error("Unsupported signed-answer receipt");
	if (
		attestation.platform !== "amd_sev_snp" ||
		attestation.provider !== OWNED_SNP_PROVIDER ||
		attestation.registryStatus !== "ACTIVE"
	)
		throw new Error("Attestation record does not cover owned SNP answers");
	const answerKey = hexBytes(receipt.answer_key, 32, "answer_key");
	if (sha256(answerKey) !== attestation.ephemeralPublicKeyHash)
		throw new Error("Answer key is not the key in the attestation record");
	const requestHash = hexBytes(receipt.request_sha256, 32, "request_sha256");
	const answerHash = hexBytes(receipt.answer_sha256, 32, "answer_sha256");
	if (
		typeof input.answer !== "string" ||
		sha256(input.answer) !== `sha256:${receipt.answer_sha256}`
	)
		throw new Error("Answer text does not match the receipt");
	if (
		input.request !== undefined &&
		sha256(input.request) !== `sha256:${receipt.request_sha256}`
	)
		throw new Error("Request does not match the receipt");
	if (!Number.isSafeInteger(receipt.signed_at) || receipt.signed_at < 0)
		throw new Error("signed_at must be a whole number of seconds");
	const signedAt = receipt.signed_at * 1000;
	const now = validTime(input.verifiedAt, "verifiedAt");
	if (signedAt >= validTime(attestation.expiresAt, "attestation.expiresAt"))
		throw new Error("Answer was signed after the attestation record expired");
	if (signedAt > now + MAX_CLOCK_SKEW_MS)
		throw new Error("Answer signing time is in the future");
	if (
		typeof receipt.signature !== "string" ||
		!/^[A-Za-z0-9+/]{86}==$/.test(receipt.signature)
	)
		throw new Error("Answer signature is missing or malformed");
	const time = Buffer.alloc(8);
	time.writeBigInt64BE(BigInt(receipt.signed_at));
	const statement = Buffer.concat([
		ANSWER_DOMAIN,
		requestHash,
		answerHash,
		time,
	]);
	const publicKey = createPublicKey({
		key: Buffer.concat([ED25519_SPKI, answerKey]),
		format: "der",
		type: "spki",
	});
	if (
		!verify(
			null,
			statement,
			publicKey,
			Buffer.from(receipt.signature, "base64"),
		)
	)
		throw new Error("Answer signature does not match the attested key");
	return {
		status: "verified",
		validatorType: "tee",
		platform: "amd_sev_snp",
		attestationReceiptHash: attestation.receiptHash,
		measurementHash: attestation.measurementHash,
		answerKeyHash: attestation.ephemeralPublicKeyHash,
		requestHash: `sha256:${receipt.request_sha256}`,
		answerHash: `sha256:${receipt.answer_sha256}`,
		signedAt: new Date(signedAt).toISOString(),
		verifiedAt: input.verifiedAt,
	};
}
