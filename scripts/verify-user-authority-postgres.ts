import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { getPgPool } from "../src/pg-storage.js";
import {
	addCreditsAuthoritative,
	consumeRequestAuthoritative,
	createEmailUserAuthoritative,
	getOrCreatePrivyUserAuthoritative,
	getUserByKeyAuthoritative,
	getUserByWalletAuthoritative,
	verifyEmailAuthoritative,
} from "../src/user-authority.js";
import {
	dispatchUserOutboxBatch,
	getUserOutboxStats,
} from "../src/user-outbox.js";

if (!process.env.DATABASE_URL?.trim()) {
	throw new Error(
		"DATABASE_URL is required for PostgreSQL authority verification",
	);
}

const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase)) {
	throw new Error(
		"PostgreSQL authority verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);
}
assert.equal(
	process.env.USER_OUTBOX_MAX_ATTEMPTS,
	"1",
	"verification requires USER_OUTBOX_MAX_ATTEMPTS=1",
);

const legacyFile = process.env.USER_DB_FILE?.trim();
if (legacyFile) {
	assert.equal(
		existsSync(legacyFile),
		false,
		"verification requires a fresh USER_DB_FILE path",
	);
}

const suffix = randomUUID();
const email = `authority-${suffix}@example.test`;
const created = await createEmailUserAuthoritative(email);
assert.equal(created.email, email);
assert.equal(created.emailVerified, false);
assert.match(created.apiKey, /^rep_[a-f0-9]{40}$/);
assert.match(created.emailVerifyToken ?? "", /^[a-f0-9]{64}$/);

const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const token = created.emailVerifyToken ?? "";
	const storedToken = await pool.query<{
		api_key: string;
		api_key_hash: string | null;
		api_key_ciphertext: string | null;
		email_verify_token_hash: string | null;
	}>(
		`SELECT api_key,api_key_hash,api_key_ciphertext,email_verify_token_hash
		 FROM rep_users WHERE id=$1`,
		[created.id],
	);
	const expectedApiKeyHash = createHash("sha256")
		.update(created.apiKey)
		.digest("hex");
	assert.equal(storedToken.rows[0]?.api_key, expectedApiKeyHash);
	assert.equal(storedToken.rows[0]?.api_key_hash, expectedApiKeyHash);
	assert.notEqual(storedToken.rows[0]?.api_key, created.apiKey);
	assert.match(storedToken.rows[0]?.api_key_ciphertext ?? "", /^uak1:/);
	assert.equal(
		storedToken.rows[0]?.email_verify_token_hash,
		createHash("sha256").update(token).digest("hex"),
	);
	assert.notEqual(storedToken.rows[0]?.email_verify_token_hash, token);

	const verified = await verifyEmailAuthoritative(token);
	assert.equal(verified?.emailVerified, true);
	assert.equal(await verifyEmailAuthoritative(token), null);

	await Promise.all(
		Array.from({ length: 20 }, () =>
			addCreditsAuthoritative(created.apiKey, 25),
		),
	);
	const credited = await getUserByKeyAuthoritative(created.apiKey);
	assert.equal(credited?.creditsCents, 500);

	const quotaResults = await Promise.all(
		Array.from({ length: 20 }, () =>
			consumeRequestAuthoritative(created.apiKey, "read"),
		),
	);
	assert.equal(
		quotaResults.every((result) => result.allowed),
		true,
	);
	const metered = await getUserByKeyAuthoritative(created.apiKey);
	assert.equal(metered?.readsUsed, 20);

	const walletAddress = "0x00000000000000000000000000000000000000a1";
	const privyInput = {
		privyUserId: `did:privy:${suffix}`,
		walletAddress,
		email: `privy-${suffix}@example.test`,
	};
	const privyFirst = await getOrCreatePrivyUserAuthoritative(privyInput);
	const privySecond = await getOrCreatePrivyUserAuthoritative(privyInput);
	assert.equal(privyFirst.id, privySecond.id);
	assert.equal(
		(await getUserByWalletAuthoritative(walletAddress))?.id,
		privyFirst.id,
	);

	const audit = await pool.query<{
		sequence: string | number;
		event_hash: string;
		previous_event_hash: string | null;
	}>(
		`SELECT sequence,event_hash,previous_event_hash
		 FROM rep_user_audit WHERE user_id=$1 ORDER BY sequence ASC`,
		[created.id],
	);
	assert.ok(
		audit.rows.length >= 23,
		"expected create, verify, credit, and quota events",
	);
	assert.equal(audit.rows[0]?.previous_event_hash, null);
	for (let index = 1; index < audit.rows.length; index += 1) {
		assert.equal(
			audit.rows[index]?.previous_event_hash,
			audit.rows[index - 1]?.event_hash,
			`audit chain break at index ${index}`,
		);
	}

	const outbox = await pool.query<{ count: string }>(
		"SELECT count(*)::text AS count FROM rep_user_outbox WHERE aggregate_id=$1",
		[created.id],
	);
	assert.equal(Number(outbox.rows[0]?.count), audit.rows.length);

	const totalOutboxBeforeDispatch = await pool.query<{ count: string }>(
		"SELECT count(*)::text AS count FROM rep_user_outbox WHERE published_at IS NULL",
	);
	const expectedDispatchCount = Number(
		totalOutboxBeforeDispatch.rows[0]?.count,
	);
	const deliveredIdempotencyKeys = new Set<string>();
	const dispatch = await dispatchUserOutboxBatch(
		pool,
		`verify-success-${suffix}`,
		async (message) => {
			assert.equal(deliveredIdempotencyKeys.has(message.idempotencyKey), false);
			deliveredIdempotencyKeys.add(message.idempotencyKey);
		},
		250,
	);
	assert.equal(dispatch.claimed, expectedDispatchCount);
	assert.equal(dispatch.published, expectedDispatchCount);
	assert.equal(dispatch.failed, 0);
	assert.equal(deliveredIdempotencyKeys.size, expectedDispatchCount);
	const repeatDispatch = await dispatchUserOutboxBatch(
		pool,
		`verify-repeat-${suffix}`,
		async () => {
			throw new Error("published events must not be redelivered");
		},
		250,
	);
	assert.equal(repeatDispatch.claimed, 0);

	await addCreditsAuthoritative(created.apiKey, 1);
	const failedDispatch = await dispatchUserOutboxBatch(
		pool,
		`verify-failure-${suffix}`,
		async () => {
			throw new Error("intentional verifier delivery failure");
		},
		1,
	);
	assert.deepEqual(failedDispatch, {
		claimed: 1,
		published: 0,
		failed: 1,
		deadLettered: 1,
	});
	const outboxStats = await getUserOutboxStats(pool);
	assert.equal(outboxStats.ready, 0);
	assert.equal(outboxStats.locked, 0);
	assert.equal(outboxStats.deadLettered, 1);
	if (legacyFile) assert.equal(existsSync(legacyFile), false);

	console.log(
		JSON.stringify({
			status: "passed",
			userId: created.id,
			auditEvents: audit.rows.length,
			outboxEvents: Number(outbox.rows[0]?.count),
			concurrentCreditsCents: credited?.creditsCents,
			concurrentReads: metered?.readsUsed,
			fileFallbackUsed: legacyFile ? existsSync(legacyFile) : false,
			apiKeyStoredPlaintext: false,
			outboxPublished: dispatch.published,
			outboxDeadLettered: outboxStats.deadLettered,
			outboxReady: outboxStats.ready,
		}),
	);
} finally {
	await pool.end();
}
