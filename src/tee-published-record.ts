import { createHash } from "node:crypto";
import type {
	TeeAttestationReceipt,
	TeeMeasurementRegistry,
} from "./tee-attestation.js";
import {
	createOwnedSnpQuoteAdapter,
	type OwnedSnpEvidence,
	type OwnedSnpEvidenceVerifier,
	type OwnedSnpPolicy,
	ownedSnpQuote,
} from "./tee-signed-answer.js";

// Reads an owned-SNP key record published on Solana, in the format the
// Research Chat `owned-snp-record.mjs` writes (`owned-snp.key-record.v1`): one
// SPL Memo transaction plus a record file holding the raw hardware evidence.
//
// The chain does not check the quote. It fixes when the record appeared, and
// because the quote's challenge must equal the transaction's recent blockhash,
// it bounds how old the evidence can be. The quote itself goes through the
// registry: approved measurement, the caller's evidence verifier, and a
// `TeeAttestationReceipt` that `verifySignedAnswer` then checks answers against.
//
// What is read from the chain is the RPC node's word. A caller who does not
// trust one node asks more than one.

export const OWNED_SNP_KEY_RECORD_VERSION = "owned-snp.key-record.v1";
export const SOLANA_MEMO_PROGRAM =
	"MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const OWNED_SNP_SCOPE = "amd-sev-snp-cpu";
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export type OwnedSnpKeyRecord = OwnedSnpEvidence & {
	version: typeof OWNED_SNP_KEY_RECORD_VERSION;
	scope: typeof OWNED_SNP_SCOPE;
	/** 48-byte launch measurement, lowercase hex. */
	measurement: string;
	/** The publisher's claimed expiry, in seconds. The reader caps it. */
	valid_until: number;
};

/** One JSON-RPC call; resolves to the `result` member or throws. */
export type SolanaRpc = (method: string, params: unknown[]) => Promise<unknown>;

export type SolanaMemoTransaction = {
	memo: string;
	recentBlockhash: string;
	payer: string;
	slot: number;
	blockTime: number;
};

export type PublishedKeyAdmission = {
	receipt: TeeAttestationReceipt;
	/** The Solana transaction id of the record. */
	signature: string;
	slot: number;
	publishedAt: string;
};

export function base58Encode(bytes: Uint8Array): string {
	let value = 0n;
	for (const byte of bytes) value = value * 256n + BigInt(byte);
	let text = "";
	for (; value > 0n; value /= 58n) text = BASE58[Number(value % 58n)] + text;
	for (const byte of bytes) {
		if (byte !== 0) break;
		text = `1${text}`;
	}
	return text;
}

export function base58Decode(text: string): Buffer {
	if (typeof text !== "string" || !/^[1-9A-HJ-NP-Za-km-z]+$/.test(text))
		throw new Error("Invalid base58 text");
	let value = 0n;
	for (const char of text) value = value * 58n + BigInt(BASE58.indexOf(char));
	const bytes: number[] = [];
	for (; value > 0n; value /= 256n) bytes.unshift(Number(value % 256n));
	for (const char of text) {
		if (char !== "1") break;
		bytes.unshift(0);
	}
	return Buffer.from(bytes);
}

/** A JSON-RPC caller for one HTTPS endpoint the host chose. */
export function createSolanaRpc(
	endpoint: string,
	fetchImpl: typeof fetch = fetch,
): SolanaRpc {
	const url = new URL(endpoint);
	if (url.protocol !== "https:" || url.username || url.password)
		throw new Error(
			"Solana RPC needs an HTTPS endpoint without credentials in the URL",
		);
	let id = 0;
	return async (method, params) => {
		const response = await fetchImpl(url, {
			method: "POST",
			redirect: "error",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
		});
		if (!response.ok)
			throw new Error(`Solana RPC returned HTTP ${response.status}`);
		const body = (await response.json()) as {
			result?: unknown;
			error?: { message?: unknown };
		};
		if (body?.error)
			throw new Error(
				`Solana RPC ${method} failed: ${String(body.error.message).slice(0, 200)}`,
			);
		return body?.result;
	};
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Read a finalized transaction that carries exactly one memo. */
export async function readSolanaMemoTransaction(
	rpc: SolanaRpc,
	signature: string,
): Promise<SolanaMemoTransaction> {
	if (base58Decode(signature).length !== 64)
		throw new Error("A transaction id is 64 bytes of base58");
	const found = await rpc("getTransaction", [
		signature,
		{
			encoding: "json",
			commitment: "finalized",
			maxSupportedTransactionVersion: 0,
		},
	]);
	if (!isRecord(found))
		throw new Error("Transaction not found or not yet finalized");
	if (!isRecord(found.meta) || found.meta.err !== null)
		throw new Error("Transaction failed on chain");
	const transaction = isRecord(found.transaction) ? found.transaction : {};
	const message = isRecord(transaction.message) ? transaction.message : {};
	const { accountKeys, instructions, recentBlockhash } = message;
	if (
		!Array.isArray(transaction.signatures) ||
		transaction.signatures[0] !== signature ||
		!Array.isArray(accountKeys) ||
		!accountKeys.every((key) => typeof key === "string") ||
		!Array.isArray(instructions) ||
		typeof recentBlockhash !== "string"
	)
		throw new Error("Unexpected transaction shape");
	const memos = instructions.filter(
		(instruction) =>
			isRecord(instruction) &&
			accountKeys[instruction.programIdIndex as number] === SOLANA_MEMO_PROGRAM,
	) as Record<string, unknown>[];
	if (memos.length !== 1 || typeof memos[0].data !== "string")
		throw new Error("Transaction does not carry exactly one memo");
	if (
		!Number.isSafeInteger(found.blockTime) ||
		!Number.isSafeInteger(found.slot)
	)
		throw new Error("Transaction has no block time");
	return {
		memo: base58Decode(memos[0].data).toString("utf8"),
		recentBlockhash,
		payer: accountKeys[0] as string,
		slot: found.slot as number,
		blockTime: found.blockTime as number,
	};
}

function hex(value: unknown, bytes: number, field: string): string {
	if (
		typeof value !== "string" ||
		value.length !== bytes * 2 ||
		!/^[a-f0-9]+$/.test(value)
	)
		throw new Error(`${field} must be ${bytes} bytes of lowercase hex`);
	return value;
}

/** The memo line a record's transaction must carry. */
export function ownedSnpKeyRecordMemo(record: OwnedSnpKeyRecord): string {
	if (
		record?.version !== OWNED_SNP_KEY_RECORD_VERSION ||
		record.scope !== OWNED_SNP_SCOPE
	)
		throw new Error("Unsupported key record");
	if (
		typeof record.attestation !== "string" ||
		!record.attestation ||
		!Number.isSafeInteger(record.valid_until) ||
		record.valid_until <= 0
	)
		throw new Error("Malformed key record");
	const measurement = hex(record.measurement, 48, "measurement");
	const answerKey = hex(record.answer_key, 32, "answer_key");
	// The digest covers these fields in this order; the publisher writes the same.
	const digest = createHash("sha256")
		.update(
			JSON.stringify({
				version: record.version,
				scope: record.scope,
				measurement,
				answer_key: answerKey,
				attestation: record.attestation,
				nonce: hex(record.nonce, 32, "nonce"),
				tls_key_sha256: hex(record.tls_key_sha256, 32, "tls_key_sha256"),
				valid_until: record.valid_until,
			}),
		)
		.digest("hex");
	return `${record.version} code=${measurement} key=${base58Encode(Buffer.from(answerKey, "hex"))} until=${record.valid_until} record=${digest}`;
}

/**
 * Admit a published key record: check it against its Solana transaction, then
 * run its hardware evidence through the registry. The returned receipt is what
 * `verifySignedAnswer` checks answers against, until it expires.
 *
 * The registry accepts each quote once, so keep the receipt: admitting the
 * same record again in the same registry is refused as a replay.
 */
export async function admitPublishedOwnedSnpKeyRecord(input: {
	registry: TeeMeasurementRegistry;
	organizationId: string;
	/** The Solana transaction id handed out with the record file. */
	signature: string;
	record: OwnedSnpKeyRecord;
	rpc: SolanaRpc;
	policy: OwnedSnpPolicy;
	verifyEvidence: OwnedSnpEvidenceVerifier;
	/** The longest validity, from the block time, this reader accepts. */
	maxValiditySeconds: number;
	verifiedAt: string;
}): Promise<PublishedKeyAdmission> {
	const { record, policy } = input;
	const expectedMemo = ownedSnpKeyRecordMemo(record);
	if (
		!Number.isSafeInteger(input.maxValiditySeconds) ||
		input.maxValiditySeconds <= 0
	)
		throw new Error("A reader sets the longest validity it accepts");
	if (record.measurement !== policy.measurement)
		throw new Error("Key record is for a different measurement");
	const onChain = await readSolanaMemoTransaction(input.rpc, input.signature);
	if (onChain.memo !== expectedMemo)
		throw new Error("On-chain memo does not match this record");
	if (
		onChain.recentBlockhash !== base58Encode(Buffer.from(record.nonce, "hex"))
	)
		throw new Error(
			"Record evidence is not bound to the transaction blockhash",
		);
	// The expiry is the publisher's claim, so it is capped from the block time.
	if (
		record.valid_until <= onChain.blockTime ||
		record.valid_until - onChain.blockTime > input.maxValiditySeconds
	)
		throw new Error("Key record validity is longer than this reader accepts");
	const evidence: OwnedSnpEvidence = {
		attestation: record.attestation,
		nonce: record.nonce,
		tls_key_sha256: record.tls_key_sha256,
		answer_key: record.answer_key,
	};
	const publishedAt = new Date(onChain.blockTime * 1000).toISOString();
	const quote = ownedSnpQuote({
		evidence,
		policy,
		issuedAt: publishedAt,
		expiresAt: new Date(record.valid_until * 1000).toISOString(),
	});
	// The registry enforces the rest: an approved, unrevoked measurement, a
	// record published after that approval and not yet expired, the evidence
	// verifier under this policy, and no replay.
	const receipt = await input.registry.verifyQuote({
		organizationId: input.organizationId,
		instructionId: `solana-memo:${input.signature}`,
		quote,
		expectedNonceHash: quote.nonceHash,
		expectedEphemeralPublicKeyHash: quote.ephemeralPublicKeyHash,
		verifiedAt: input.verifiedAt,
		providerAdapter: createOwnedSnpQuoteAdapter({
			evidence,
			policy,
			verifyEvidence: input.verifyEvidence,
		}),
	});
	return {
		receipt,
		signature: input.signature,
		slot: onChain.slot,
		publishedAt,
	};
}
