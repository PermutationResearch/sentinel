import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { TeeMeasurementRegistry } from "../src/tee-attestation.js";
import {
	admitPublishedOwnedSnpKeyRecord,
	base58Decode,
	base58Encode,
	createSolanaRpc,
	type OwnedSnpKeyRecord,
	readSolanaMemoTransaction,
	type SolanaRpc,
} from "../src/tee-published-record.js";
import {
	type OwnedSnpAnswerReceipt,
	type OwnedSnpEvidenceVerifier,
	type OwnedSnpPolicy,
	ownedSnpAnswerKeyHash,
	ownedSnpMeasurementHash,
	verifySignedAnswer,
} from "../src/tee-signed-answer.js";

// Key records in the format the Research Chat owned-snp code publishes.
// `devnet` is a real transaction, exactly as Solana devnet returned it;
// `simulated` comes with answers signed by the same guest key. Every quote is
// synthetic, so these tests show that the formats agree and the chain data is
// read correctly, not that any hardware was checked.
type Entry = {
	signature: string;
	record: OwnedSnpKeyRecord;
	transaction: {
		blockTime: number | null;
		slot: number;
		meta: { err: unknown };
		transaction: {
			signatures: string[];
			message: {
				accountKeys: string[];
				recentBlockhash: string;
				instructions: { programIdIndex: number; data: string }[];
			};
		};
	};
};
const fixture = JSON.parse(
	readFileSync(
		new URL("./fixtures/owned-snp-key-records.json", import.meta.url),
		"utf8",
	),
) as {
	policy: OwnedSnpPolicy;
	devnet: Entry;
	simulated: Entry & {
		calls: { answer: string; receipt: OwnedSnpAnswerReceipt }[];
	};
};
const { policy, devnet, simulated } = fixture;
const iso = (seconds: number) => new Date(seconds * 1000).toISOString();

/** An RPC node that knows one finalized transaction, possibly altered. */
function ledger(
	entry: Entry,
	change: (tx: Entry["transaction"]) => void = () => {},
): SolanaRpc {
	return async (method, params) => {
		assert.equal(method, "getTransaction");
		assert.deepEqual(params[1], {
			encoding: "json",
			commitment: "finalized",
			maxSupportedTransactionVersion: 0,
		});
		if (params[0] !== entry.signature) return null;
		const tx = structuredClone(entry.transaction);
		change(tx);
		return tx;
	};
}

function registryApprovedAt(approvedAt: string): TeeMeasurementRegistry {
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
			validUntil: "2026-11-21T19:00:00.000Z",
		},
	);
	registry.approve(
		{
			organizationId: "org_1",
			actorId: "bob",
			roles: ["tee_measurement_approver"],
		},
		{ platform: "amd_sev_snp", measurementHash, approvedAt },
	);
	return registry;
}

const accept: OwnedSnpEvidenceVerifier = async () => true;

function admit(
	entry: Entry,
	overrides: Partial<
		Parameters<typeof admitPublishedOwnedSnpKeyRecord>[0]
	> = {},
) {
	return admitPublishedOwnedSnpKeyRecord({
		registry: registryApprovedAt("2026-11-19T19:01:00.000Z"),
		organizationId: "org_1",
		signature: entry.signature,
		record: entry.record,
		rpc: ledger(entry),
		policy,
		verifyEvidence: accept,
		maxValiditySeconds: 86400,
		verifiedAt: iso((entry.transaction.blockTime as number) + 60),
		...overrides,
	});
}

test("a record published on Solana devnet is admitted from the transaction as the chain returned it", async () => {
	// The line a block explorer shows for this transaction, copied from devnet.
	assert.equal(
		base58Decode(
			devnet.transaction.transaction.message.instructions[0].data,
		).toString("utf8"),
		`owned-snp.key-record.v1 code=${"ab".repeat(48)} key=5KSfc54Wo7godfGQ23CwS8dPwQo9DTxLJ4tm9NGknLKR until=1795137969 record=4583c368a85b865dc46dc631ab60b55699b97279b97134398069481165317072`,
	);
	const seen: unknown[] = [];
	const admitted = await admit(devnet, {
		verifyEvidence: async (request) => {
			seen.push(request);
			return true;
		},
	});
	assert.equal(
		admitted.signature,
		"DdjGfrLtP5NN6x7qbT9m5dApewTvfBEb96qqB1jJs91yTPY9K5VtvYo5ZFgv2y3bjSVZDE3EPLP788iq79ryLmK",
	);
	assert.equal(admitted.slot, 524171181);
	assert.equal(admitted.publishedAt, "2026-11-20T00:26:09.000Z");
	const { receipt } = admitted;
	assert.equal(receipt.registryStatus, "ACTIVE");
	assert.equal(receipt.platform, "amd_sev_snp");
	assert.equal(
		receipt.measurementHash,
		ownedSnpMeasurementHash(policy.measurement),
	);
	assert.equal(
		receipt.ephemeralPublicKeyHash,
		ownedSnpAnswerKeyHash(devnet.record.answer_key),
	);
	assert.equal(receipt.expiresAt, "2026-11-20T01:26:09.000Z");
	assert.deepEqual(
		seen,
		[
			{
				attestation: devnet.record.attestation,
				nonce: devnet.record.nonce,
				tls_key_sha256: devnet.record.tls_key_sha256,
				answer_key: devnet.record.answer_key,
				...policy,
			},
		],
		"the hardware evidence from the record file is checked under this reader's policy",
	);
	// Opt in to read the same transaction from the network, read-only:
	// SENTINEL_SOLANA_RPC=https://api.devnet.solana.com
	if (process.env.SENTINEL_SOLANA_RPC) {
		const live = await readSolanaMemoTransaction(
			createSolanaRpc(process.env.SENTINEL_SOLANA_RPC),
			devnet.signature,
		);
		assert.deepEqual(
			live,
			await readSolanaMemoTransaction(ledger(devnet), devnet.signature),
		);
	}
});

test("answers signed by the recorded key verify against the admitted record", async () => {
	const { receipt } = await admit(simulated);
	const verifiedAt = iso((simulated.transaction.blockTime as number) + 60);
	for (const call of simulated.calls) {
		const verdict = verifySignedAnswer({
			receipt: call.receipt,
			answer: call.answer,
			attestation: receipt,
			verifiedAt,
		});
		assert.equal(verdict.status, "verified");
		assert.equal(verdict.attestationReceiptHash, receipt.receiptHash);
		assert.equal(verdict.answerHash, `sha256:${call.receipt.answer_sha256}`);
	}
	// The same answers do not verify against another key's record.
	const other = await admit(devnet);
	assert.throws(
		() =>
			verifySignedAnswer({
				receipt: simulated.calls[0].receipt,
				answer: simulated.calls[0].answer,
				attestation: other.receipt,
				verifiedAt: iso((devnet.transaction.blockTime as number) + 60),
			}),
		/not the key in the attestation record/,
	);
});

test("a record that does not match its transaction, this reader's policy or its clock is refused", async () => {
	const { record, transaction } = devnet;
	const blockTime = transaction.blockTime as number;
	// A record file altered after publication no longer matches the memo.
	await assert.rejects(
		admit(devnet, {
			record: { ...record, valid_until: record.valid_until + 1 },
		}),
		/memo does not match/,
	);
	await assert.rejects(
		admit(devnet, { record: { ...record, answer_key: "9c".repeat(32) } }),
		/memo does not match/,
	);
	await assert.rejects(
		admit(devnet, {
			record: {
				...record,
				attestation: Buffer.from("other evidence").toString("base64"),
			},
		}),
		/memo does not match/,
	);
	// The evidence must be bound to the transaction's own recent blockhash.
	await assert.rejects(
		admit(devnet, {
			rpc: ledger(devnet, (tx) => {
				tx.transaction.message.recentBlockhash = base58Encode(
					Buffer.alloc(32, 7),
				);
			}),
		}),
		/not bound to the transaction blockhash/,
	);
	// This reader's policy and clock decide, not the publisher's claims.
	await assert.rejects(
		admit(devnet, {
			policy: { ...policy, measurement: "cd".repeat(48) },
		}),
		/different measurement/,
	);
	assert.equal(record.valid_until - blockTime, 3600);
	await assert.rejects(
		admit(devnet, { maxValiditySeconds: 3599 }),
		/longer than this reader accepts/,
	);
	assert.equal(
		(await admit(devnet, { maxValiditySeconds: 3600 })).receipt.registryStatus,
		"ACTIVE",
	);
	await assert.rejects(
		admit(devnet, { verifiedAt: iso(record.valid_until) }),
		/outside its validity period/,
	);
	await assert.rejects(
		admit(devnet, { verifyEvidence: async () => false }),
		/signature verification failed/,
	);
	// A transaction that failed, or cannot be found, is not a record.
	await assert.rejects(
		admit(devnet, {
			rpc: ledger(devnet, (tx) => {
				tx.meta.err = { InstructionError: [0, "Custom"] };
			}),
		}),
		/failed on chain/,
	);
	await assert.rejects(
		admit(devnet, { rpc: async () => null }),
		/not found or not yet finalized/,
	);
});

test("the registry's own rules still apply to a published record", async () => {
	// A measurement nobody approved.
	await assert.rejects(
		admit(devnet, { registry: new TeeMeasurementRegistry() }),
		/not active and current/,
	);
	// A record published before the measurement was approved here.
	await assert.rejects(
		admit(devnet, {
			registry: registryApprovedAt(
				iso((devnet.transaction.blockTime as number) + 1),
			),
		}),
		/predates measurement approval/,
	);
	// The same record admitted twice is a replay; the first receipt is the one to keep.
	const registry = registryApprovedAt("2026-11-19T19:01:00.000Z");
	await admit(devnet, { registry });
	await assert.rejects(admit(devnet, { registry }), /already consumed/);
	// A measurement revoked after approval.
	const revoked = registryApprovedAt("2026-11-19T19:01:00.000Z");
	revoked.revoke(
		{
			organizationId: "org_1",
			actorId: "alice",
			roles: ["tee_security_admin"],
		},
		{
			platform: "amd_sev_snp",
			measurementHash: ownedSnpMeasurementHash(policy.measurement),
			revokedAt: "2026-11-19T23:00:00.000Z",
			reason: "synthetic advisory",
		},
	);
	await assert.rejects(
		admit(devnet, { registry: revoked }),
		/not active and current/,
	);
});

test("the Solana reader refuses what it cannot vouch for", async () => {
	assert.equal(base58Encode(Buffer.from("Hello World!")), "2NEpo7TZRRrLZSi2U");
	assert.equal(base58Encode(Buffer.from("0000287fb4cd", "hex")), "11233QC4");
	assert.deepEqual(
		base58Decode("11233QC4"),
		Buffer.from("0000287fb4cd", "hex"),
	);
	assert.throws(() => base58Decode("0OIl"), /Invalid base58/);
	assert.throws(() => createSolanaRpc("http://rpc.example.test"), /HTTPS/);
	assert.throws(
		() => createSolanaRpc("https://user:secret@rpc.example.test"),
		/HTTPS/,
	);
	const refusing = createSolanaRpc("https://rpc.example.test", (async (
		_url: unknown,
		init?: RequestInit,
	) => {
		assert.equal(init?.redirect, "error");
		return {
			ok: true,
			json: async () => ({ error: { message: "synthetic refusal" } }),
		};
	}) as unknown as typeof fetch);
	await assert.rejects(
		refusing("getSlot", []),
		/getSlot failed: synthetic refusal/,
	);

	const read = (change: (tx: Entry["transaction"]) => void) =>
		readSolanaMemoTransaction(ledger(devnet, change), devnet.signature);
	assert.deepEqual(await read(() => {}), {
		memo: base58Decode(
			devnet.transaction.transaction.message.instructions[0].data,
		).toString("utf8"),
		recentBlockhash: devnet.transaction.transaction.message.recentBlockhash,
		payer: "CZjxkgT2MhdSBSDZDLHqqJdEHKYD2oPGFefnbDDr85rq",
		slot: 524171181,
		blockTime: 1795134369,
	});
	await assert.rejects(
		read((tx) => {
			tx.transaction.signatures[0] = simulated.signature;
		}),
		/Unexpected transaction shape/,
	);
	await assert.rejects(
		read((tx) => {
			const { instructions } = tx.transaction.message;
			instructions.push(instructions[0]);
		}),
		/exactly one memo/,
	);
	await assert.rejects(
		read((tx) => {
			tx.transaction.message.accountKeys[1] = "1".repeat(32);
		}),
		/exactly one memo/,
	);
	await assert.rejects(
		read((tx) => {
			tx.blockTime = null;
		}),
		/no block time/,
	);
	await assert.rejects(
		readSolanaMemoTransaction(ledger(devnet), "abc"),
		/64 bytes of base58/,
	);
});
