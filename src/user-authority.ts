import { createHash, randomBytes, randomUUID } from "node:crypto";
import { DEV_MODE } from "./config.js";
import { getPgPool, type Pool, type PoolClient } from "./pg-storage.js";
import { PAYG, type PaygOp, PLANS, type PlanId } from "./plans.js";
import {
	decryptUserApiKey,
	encryptUserApiKey,
	userApiKeyLookupHash,
} from "./user-api-key-crypto.js";
import type { ConsumeResult, User } from "./user-types.js";

type FileUserStore = typeof import("./store.js");
let fileUserStore: Promise<FileUserStore> | undefined;

function developmentFileStore(): Promise<FileUserStore> {
	if (!DEV_MODE || process.env.DATABASE_URL?.trim())
		throw new UserAuthorityUnavailableError(
			"File user authority is restricted to development without DATABASE_URL",
		);
	fileUserStore ??= import("./store.js");
	return fileUserStore;
}

type UserRow = {
	api_key: string;
	api_key_hash: string | null;
	api_key_ciphertext: string | null;
	id: string;
	email: string | null;
	wallet_address: string | null;
	privy_user_id: string | null;
	auth_method: User["authMethod"];
	plan: PlanId;
	reads_used: number;
	writes_used: number;
	billing_cycle_start: string;
	credits_cents: number;
	stripe_customer_id: string | null;
	stripe_subscription_id: string | null;
	created_at: string;
	email_verified: boolean;
	email_verify_token_expires_at: string | null;
};

const USER_COLUMNS = `
	api_key,api_key_hash,api_key_ciphertext,id,email,wallet_address,privy_user_id,auth_method,plan,
	reads_used,writes_used,billing_cycle_start,credits_cents,
	stripe_customer_id,stripe_subscription_id,created_at,
	email_verified,email_verify_token_expires_at
`;

export class UserAuthorityUnavailableError extends Error {
	constructor(message = "PostgreSQL user authority is unavailable") {
		super(message);
		this.name = "UserAuthorityUnavailableError";
	}
}

function usePostgresAuthority(): boolean {
	return !DEV_MODE || Boolean(process.env.DATABASE_URL?.trim());
}

async function authorityPool(): Promise<Pool | null> {
	if (!usePostgresAuthority()) return null;
	const pool = await getPgPool();
	if (!pool) throw new UserAuthorityUnavailableError();
	return pool;
}

function normalizeEmail(email: string): string {
	return email.trim().toLowerCase();
}

function tokenHash(token: string): string {
	return createHash("sha256").update(token).digest("hex");
}

function rowToUser(row: UserRow): User {
	if (!row.api_key_ciphertext)
		throw new Error("PostgreSQL user row requires secure API-key migration");
	return {
		apiKey: decryptUserApiKey(row.api_key_ciphertext),
		id: row.id,
		email: row.email ?? undefined,
		walletAddress: row.wallet_address ?? undefined,
		privyUserId: row.privy_user_id ?? undefined,
		authMethod: row.auth_method,
		plan: row.plan,
		readsUsed: row.reads_used,
		writesUsed: row.writes_used,
		billingCycleStart: row.billing_cycle_start,
		creditsCents: row.credits_cents,
		stripeCustomerId: row.stripe_customer_id ?? undefined,
		stripeSubscriptionId: row.stripe_subscription_id ?? undefined,
		createdAt: row.created_at,
		emailVerified: row.email_verified,
		emailVerifyTokenExpiresAt: row.email_verify_token_expires_at ?? undefined,
	};
}

function stable(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
	if (value && typeof value === "object") {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${stable(record[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

async function withTransaction<T>(
	pool: Pool,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const client = await pool.connect();
	let began = false;
	try {
		await client.query("BEGIN");
		began = true;
		const result = await fn(client);
		await client.query("COMMIT");
		return result;
	} catch (error) {
		if (began) await client.query("ROLLBACK").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

async function recordMutation(
	client: PoolClient,
	userId: string,
	eventType: string,
	payload: Record<string, unknown>,
): Promise<void> {
	const previous = await client.query<{ event_hash: string }>(
		`SELECT event_hash FROM rep_user_audit
		 WHERE user_id=$1 ORDER BY sequence DESC LIMIT 1`,
		[userId],
	);
	const eventId = randomUUID();
	const previousEventHash = previous.rows[0]?.event_hash ?? null;
	const createdAt = new Date().toISOString();
	const eventHash = createHash("sha256")
		.update(
			stable({
				eventId,
				userId,
				eventType,
				payload,
				previousEventHash,
				createdAt,
			}),
		)
		.digest("hex");
	await client.query(
		`INSERT INTO rep_user_audit
		 (event_id,user_id,event_type,payload,previous_event_hash,event_hash,created_at)
		 VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7::timestamptz)`,
		[
			eventId,
			userId,
			eventType,
			JSON.stringify(payload),
			previousEventHash,
			eventHash,
			createdAt,
		],
	);
	await client.query(
		`INSERT INTO rep_user_outbox
		 (outbox_id,aggregate_id,topic,payload,idempotency_key)
		 VALUES ($1,$2,$3,$4::jsonb,$5)`,
		[
			randomUUID(),
			userId,
			`user.${eventType}`,
			JSON.stringify({ eventId, userId, eventType, eventHash, createdAt }),
			`user-event:${eventId}`,
		],
	);
}

async function queryOne(
	pool: Pool,
	where: string,
	value: string,
): Promise<User | undefined> {
	const result = await pool.query<UserRow>(
		`SELECT ${USER_COLUMNS} FROM rep_users WHERE ${where}=$1`,
		[value],
	);
	return result.rows[0] ? rowToUser(result.rows[0]) : undefined;
}

export async function getUserByKeyAuthoritative(
	apiKey: string,
): Promise<User | undefined> {
	const pool = await authorityPool();
	return pool
		? queryOne(pool, "api_key_hash", userApiKeyLookupHash(apiKey))
		: (await developmentFileStore()).getUserByKey(apiKey);
}

export async function getUserByIdAuthoritative(
	id: string,
): Promise<User | undefined> {
	const pool = await authorityPool();
	return pool
		? queryOne(pool, "id", id)
		: (await developmentFileStore()).getUserById(id);
}

export async function getUserByEmailAuthoritative(
	email: string,
): Promise<User | undefined> {
	const normalized = normalizeEmail(email);
	const pool = await authorityPool();
	return pool
		? queryOne(pool, "email", normalized)
		: (await developmentFileStore()).getUserByEmail(normalized);
}

export async function getUserByPrivyAuthoritative(
	privyUserId: string,
): Promise<User | undefined> {
	const pool = await authorityPool();
	return pool
		? queryOne(pool, "privy_user_id", privyUserId)
		: (await developmentFileStore()).getUserByPrivy(privyUserId);
}

export async function getUserByWalletAuthoritative(
	walletAddress: string,
): Promise<User | undefined> {
	const normalized = walletAddress.toLowerCase();
	const pool = await authorityPool();
	return pool
		? queryOne(pool, "LOWER(wallet_address)", normalized)
		: (await developmentFileStore()).getUserByWallet(normalized);
}

export async function getUserByStripeAuthoritative(
	stripeCustomerId: string,
): Promise<User | undefined> {
	const pool = await authorityPool();
	return pool
		? queryOne(pool, "stripe_customer_id", stripeCustomerId)
		: (await developmentFileStore()).getUserByStripe(stripeCustomerId);
}

function newUser(fields: Partial<User>): User {
	return {
		id: randomBytes(8).toString("hex"),
		authMethod: "email",
		apiKey: `rep_${randomBytes(20).toString("hex")}`,
		plan: "free",
		readsUsed: 0,
		writesUsed: 0,
		billingCycleStart: new Date().toISOString(),
		creditsCents: 0,
		createdAt: new Date().toISOString(),
		emailVerified: false,
		...fields,
	};
}

export async function createEmailUserAuthoritative(
	email: string,
): Promise<User> {
	const normalized = normalizeEmail(email);
	const pool = await authorityPool();
	if (!pool) return (await developmentFileStore()).createEmailUser(normalized);

	const verificationToken = randomBytes(32).toString("hex");
	const verificationExpiresAt = new Date(
		Date.now() + 72 * 60 * 60 * 1_000,
	).toISOString();
	const user = newUser({
		email: normalized,
		emailVerified: false,
		emailVerifyToken: verificationToken,
		emailVerifyTokenExpiresAt: verificationExpiresAt,
	});
	const apiKeyHash = userApiKeyLookupHash(user.apiKey);
	const apiKeyCiphertext = encryptUserApiKey(user.apiKey);
	try {
		return await withTransaction(pool, async (client) => {
			await client.query(
				`INSERT INTO rep_users
				 (api_key,api_key_hash,api_key_ciphertext,id,email,auth_method,plan,reads_used,writes_used,
				  billing_cycle_start,credits_cents,created_at,email_verified,
				  email_verify_token_hash,email_verify_token_expires_at)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
				[
					apiKeyHash,
					apiKeyHash,
					apiKeyCiphertext,
					user.id,
					user.email,
					user.authMethod,
					user.plan,
					user.readsUsed,
					user.writesUsed,
					user.billingCycleStart,
					user.creditsCents,
					user.createdAt,
					user.emailVerified,
					tokenHash(verificationToken),
					verificationExpiresAt,
				],
			);
			await recordMutation(client, user.id, "created", {
				authMethod: user.authMethod,
				emailVerified: user.emailVerified,
			});
			return user;
		});
	} catch (error) {
		if (
			typeof error === "object" &&
			error !== null &&
			"code" in error &&
			error.code === "23505"
		)
			throw new Error("Email already registered");
		throw error;
	}
}

export async function verifyEmailAuthoritative(
	token: string,
): Promise<User | null> {
	const pool = await authorityPool();
	if (!pool) return (await developmentFileStore()).verifyEmail(token);
	return withTransaction(pool, async (client) => {
		const found = await client.query<UserRow>(
			`SELECT ${USER_COLUMNS} FROM rep_users
			 WHERE email_verify_token_hash=$1 FOR UPDATE`,
			[tokenHash(token)],
		);
		const row = found.rows[0];
		if (!row || row.email_verified) return null;
		if (
			row.email_verify_token_expires_at &&
			new Date(row.email_verify_token_expires_at).getTime() < Date.now()
		)
			return null;
		const updated = await client.query<UserRow>(
			`UPDATE rep_users SET email_verified=TRUE,
			 email_verify_token_hash=NULL,email_verify_token_expires_at=NULL
			 WHERE id=$1 RETURNING ${USER_COLUMNS}`,
			[row.id],
		);
		await recordMutation(client, row.id, "email_verified", {});
		return rowToUser(updated.rows[0]);
	});
}

export async function emailVerificationForResendAuthoritative(
	email: string,
): Promise<{ user: User; token: string } | null> {
	const normalized = normalizeEmail(email);
	const pool = await authorityPool();
	if (!pool) {
		const user = (await developmentFileStore()).getUserByEmail(normalized);
		return user && !user.emailVerified && user.emailVerifyToken
			? { user, token: user.emailVerifyToken }
			: null;
	}
	return withTransaction(pool, async (client) => {
		const found = await client.query<UserRow>(
			`SELECT ${USER_COLUMNS} FROM rep_users WHERE email=$1 FOR UPDATE`,
			[normalized],
		);
		const row = found.rows[0];
		if (!row || row.email_verified) return null;
		const token = randomBytes(32).toString("hex");
		const expiresAt = new Date(Date.now() + 72 * 60 * 60 * 1_000).toISOString();
		const updated = await client.query<UserRow>(
			`UPDATE rep_users SET email_verify_token_hash=$1,
			 email_verify_token_expires_at=$2 WHERE id=$3
			 RETURNING ${USER_COLUMNS}`,
			[tokenHash(token), expiresAt, row.id],
		);
		await recordMutation(client, row.id, "email_verification_rotated", {});
		return { user: rowToUser(updated.rows[0]), token };
	});
}

export async function getOrCreatePrivyUserAuthoritative(input: {
	privyUserId: string;
	walletAddress?: string;
	email?: string;
}): Promise<User> {
	const pool = await authorityPool();
	if (!pool) {
		const fileStore = await developmentFileStore();
		const existing = fileStore.getUserByPrivy(input.privyUserId);
		return (
			existing ??
			fileStore.createPrivyUser(
				input.privyUserId,
				input.walletAddress,
				input.email,
			)
		);
	}
	return withTransaction(pool, async (client) => {
		await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
			`privy:${input.privyUserId}`,
		]);
		const existing = await client.query<UserRow>(
			`SELECT ${USER_COLUMNS} FROM rep_users WHERE privy_user_id=$1 FOR UPDATE`,
			[input.privyUserId],
		);
		if (existing.rows[0]) return rowToUser(existing.rows[0]);
		if (input.email) {
			const emailOwner = await client.query<UserRow>(
				`SELECT ${USER_COLUMNS} FROM rep_users WHERE email=$1 FOR UPDATE`,
				[normalizeEmail(input.email)],
			);
			if (emailOwner.rows[0])
				throw new Error(
					"Existing account requires explicit authenticated Privy linking",
				);
		}
		const user = newUser({
			privyUserId: input.privyUserId,
			walletAddress: input.walletAddress?.toLowerCase(),
			email: input.email ? normalizeEmail(input.email) : undefined,
			authMethod: "privy",
			emailVerified: true,
		});
		const apiKeyHash = userApiKeyLookupHash(user.apiKey);
		await client.query(
			`INSERT INTO rep_users
			 (api_key,api_key_hash,api_key_ciphertext,id,email,wallet_address,privy_user_id,auth_method,plan,
			  reads_used,writes_used,billing_cycle_start,credits_cents,created_at,email_verified)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			[
				apiKeyHash,
				apiKeyHash,
				encryptUserApiKey(user.apiKey),
				user.id,
				user.email ?? null,
				user.walletAddress ?? null,
				user.privyUserId,
				user.authMethod,
				user.plan,
				user.readsUsed,
				user.writesUsed,
				user.billingCycleStart,
				user.creditsCents,
				user.createdAt,
				user.emailVerified,
			],
		);
		await recordMutation(client, user.id, "privy_linked", {
			walletLinked: Boolean(user.walletAddress),
			emailLinked: Boolean(user.email),
		});
		return user;
	});
}

export async function linkPrivyIdentityAuthoritative(input: {
	userId: string;
	privyUserId: string;
	walletAddress?: string;
	email?: string;
}): Promise<User> {
	const pool = await authorityPool();
	if (!pool)
		throw new Error("Privy account linking requires PostgreSQL authority");
	return withTransaction(pool, async (client) => {
		await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
			`privy:${input.privyUserId}`,
		]);
		const target = await client.query<UserRow>(
			`SELECT ${USER_COLUMNS} FROM rep_users WHERE id=$1 FOR UPDATE`,
			[input.userId],
		);
		const current = target.rows[0];
		if (!current) throw new Error("User not found");
		const bound = await client.query<UserRow>(
			`SELECT ${USER_COLUMNS} FROM rep_users WHERE privy_user_id=$1 FOR UPDATE`,
			[input.privyUserId],
		);
		if (bound.rows[0] && bound.rows[0].id !== input.userId)
			throw new Error("Privy identity is already linked to another account");
		if (current.privy_user_id && current.privy_user_id !== input.privyUserId)
			throw new Error("Account already has a different Privy identity");
		if (
			input.email &&
			current.email &&
			normalizeEmail(input.email) !== normalizeEmail(current.email)
		)
			throw new Error("Privy email does not match the authenticated account");
		const updated = await client.query<UserRow>(
			`UPDATE rep_users
			 SET privy_user_id=$2,
			     wallet_address=COALESCE($3,wallet_address),
			     auth_method='privy',
			     email_verified=CASE WHEN $4::boolean THEN TRUE ELSE email_verified END
			 WHERE id=$1 RETURNING ${USER_COLUMNS}`,
			[
				input.userId,
				input.privyUserId,
				input.walletAddress?.toLowerCase() ?? null,
				Boolean(
					input.email &&
						current.email &&
						normalizeEmail(input.email) === normalizeEmail(current.email),
				),
			],
		);
		await recordMutation(client, input.userId, "privy_linked", {
			privyUserIdHash: createHash("sha256")
				.update(input.privyUserId)
				.digest("hex"),
			walletLinked: Boolean(input.walletAddress),
			emailMatched: Boolean(input.email && current.email),
		});
		return rowToUser(updated.rows[0]);
	});
}

export type LegacyUserImportResult = {
	userId: string;
	status: "would-import" | "imported" | "already-present";
};

export async function importLegacyUserAuthoritative(
	user: User,
	options: { dryRun: boolean },
): Promise<LegacyUserImportResult> {
	if (!/^rep_[a-f0-9]{40}$/i.test(user.apiKey))
		throw new Error(`Legacy user ${user.id} has an invalid API-key format`);
	if (!/^[a-f0-9]{16}$/i.test(user.id))
		throw new Error(`Legacy user id has an invalid format`);
	const pool = await authorityPool();
	if (!pool)
		throw new UserAuthorityUnavailableError(
			"Legacy migration requires PostgreSQL authority",
		);
	return withTransaction(pool, async (client) => {
		const apiKeyHash = userApiKeyLookupHash(user.apiKey);
		const existing = await client.query<{
			id: string;
			api_key_hash: string | null;
			email: string | null;
		}>(
			`SELECT id,api_key_hash,email FROM rep_users
			 WHERE api_key_hash=$1 OR id=$2 OR ($3::text IS NOT NULL AND email=$3)
			 FOR UPDATE`,
			[apiKeyHash, user.id, user.email ?? null],
		);
		if (existing.rows.length > 0) {
			const same = existing.rows.find(
				(row) => row.id === user.id && row.api_key_hash === apiKeyHash,
			);
			if (!same)
				throw new Error(
					`Legacy user ${user.id} conflicts with an existing PostgreSQL identity`,
				);
			return { userId: user.id, status: "already-present" };
		}
		if (options.dryRun) return { userId: user.id, status: "would-import" };

		await client.query(
			`INSERT INTO rep_users
			 (api_key,api_key_hash,api_key_ciphertext,id,email,wallet_address,
			  privy_user_id,auth_method,plan,reads_used,writes_used,
			  billing_cycle_start,credits_cents,stripe_customer_id,
			  stripe_subscription_id,created_at,email_verified,
			  email_verify_token_hash,email_verify_token_expires_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
			[
				apiKeyHash,
				apiKeyHash,
				encryptUserApiKey(user.apiKey),
				user.id,
				user.email ? normalizeEmail(user.email) : null,
				user.walletAddress?.toLowerCase() ?? null,
				user.privyUserId ?? null,
				user.authMethod,
				user.plan,
				user.readsUsed,
				user.writesUsed,
				user.billingCycleStart,
				user.creditsCents,
				user.stripeCustomerId ?? null,
				user.stripeSubscriptionId ?? null,
				user.createdAt,
				user.emailVerified,
				user.emailVerifyToken ? tokenHash(user.emailVerifyToken) : null,
				user.emailVerifyTokenExpiresAt ?? null,
			],
		);
		await recordMutation(client, user.id, "legacy_imported", {
			authMethod: user.authMethod,
			emailVerified: user.emailVerified,
			plan: user.plan,
		});
		return { userId: user.id, status: "imported" };
	});
}

export async function updateUserAuthoritative(
	apiKey: string,
	patch: Partial<User>,
): Promise<User> {
	const pool = await authorityPool();
	if (!pool) return (await developmentFileStore()).updateUser(apiKey, patch);
	return withTransaction(pool, async (client) => {
		const found = await client.query<UserRow>(
			`SELECT ${USER_COLUMNS} FROM rep_users WHERE api_key_hash=$1 FOR UPDATE`,
			[userApiKeyLookupHash(apiKey)],
		);
		if (!found.rows[0]) throw new Error("User not found");
		const current = rowToUser(found.rows[0]);
		const next = {
			...current,
			...patch,
			email: patch.email ? normalizeEmail(patch.email) : current.email,
		};
		const updated = await client.query<UserRow>(
			`UPDATE rep_users SET
			 email=$2,wallet_address=$3,privy_user_id=$4,auth_method=$5,plan=$6,
			 reads_used=$7,writes_used=$8,billing_cycle_start=$9,credits_cents=$10,
			 stripe_customer_id=$11,stripe_subscription_id=$12,email_verified=$13
			 WHERE api_key_hash=$1 RETURNING ${USER_COLUMNS}`,
			[
				userApiKeyLookupHash(apiKey),
				next.email ?? null,
				next.walletAddress ?? null,
				next.privyUserId ?? null,
				next.authMethod,
				next.plan,
				next.readsUsed,
				next.writesUsed,
				next.billingCycleStart,
				next.creditsCents,
				next.stripeCustomerId ?? null,
				next.stripeSubscriptionId ?? null,
				next.emailVerified,
			],
		);
		await recordMutation(client, current.id, "updated", {
			fields: Object.keys(patch).sort(),
		});
		return rowToUser(updated.rows[0]);
	});
}

export type DeleteUserResult =
	| { deleted: true }
	| { deleted: false; reason: "not_found" | "owns_proxy_tokens" };

export type DeleteUserOptions = {
	/**
	 * Deletes the account's customer at the payment provider. Required when the
	 * account has one; if it throws, nothing is deleted here either.
	 */
	deleteBillingCustomer?: (customerId: string) => Promise<void>;
};

async function deleteBillingCustomer(
	customerId: string | null | undefined,
	options: DeleteUserOptions,
): Promise<void> {
	if (!customerId) return;
	if (!options.deleteBillingCustomer)
		throw new Error(
			"This account has a payment-provider customer; deleteBillingCustomer is required",
		);
	await options.deleteBillingCustomer(customerId);
}

/**
 * Deletes an account for good: its customer at the payment provider, the user
 * row with its email and keys, and what only it owns (sign-in sessions,
 * two-factor factors and recovery codes). The audit trail keeps the
 * pseudonymous id, ending with a "deleted" event, until the retention jobs
 * remove it (privacy/retention-jobs.ts). An account that owns proxy tokens is
 * refused: those belong to an organization's API setup and are not removed
 * here.
 */
export async function deleteUserAuthoritative(
	userId: string,
	options: DeleteUserOptions = {},
): Promise<DeleteUserResult> {
	const pool = await authorityPool();
	if (!pool) {
		const store = await developmentFileStore();
		const user = store.getUserById(userId);
		if (!user) return { deleted: false, reason: "not_found" };
		await deleteBillingCustomer(user.stripeCustomerId, options);
		return (await store.deleteUser(userId))
			? { deleted: true }
			: { deleted: false, reason: "not_found" };
	}
	return withTransaction<DeleteUserResult>(pool, async (client) => {
		const found = await client.query<{ stripe_customer_id: string | null }>(
			"SELECT stripe_customer_id FROM rep_users WHERE id=$1 FOR UPDATE",
			[userId],
		);
		if (!found.rows.length) return { deleted: false, reason: "not_found" };
		const tokens = await client.query(
			"SELECT 1 FROM rep_proxy_tokens WHERE owner_user_id=$1 LIMIT 1",
			[userId],
		);
		if (tokens.rows.length)
			return { deleted: false, reason: "owns_proxy_tokens" };
		// Inside the transaction: if the provider refuses, the account stays whole.
		await deleteBillingCustomer(found.rows[0].stripe_customer_id, options);
		await client.query(
			`DELETE FROM rep_mfa_recovery_codes WHERE factor_id IN
			 (SELECT factor_id FROM rep_mfa_factors WHERE user_id=$1)`,
			[userId],
		);
		await client.query("DELETE FROM rep_mfa_factors WHERE user_id=$1", [
			userId,
		]);
		await client.query("DELETE FROM rep_auth_sessions WHERE user_id=$1", [
			userId,
		]);
		await recordMutation(client, userId, "deleted", {});
		await client.query("DELETE FROM rep_users WHERE id=$1", [userId]);
		return { deleted: true };
	});
}

/** Payments already credited by a development server without a database. */
const developmentFulfilments = new Set<string>();

/**
 * Adds prepaid credits. With `fulfilmentRef` (a Stripe Checkout Session id),
 * the same payment is credited once however often its notice arrives: the
 * reference is recorded in the same transaction as the credit.
 */
export async function addCreditsAuthoritative(
	apiKey: string,
	usdCents: number,
	options: { fulfilmentRef?: string } = {},
): Promise<User> {
	if (!Number.isSafeInteger(usdCents) || usdCents <= 0)
		throw new Error("Credit amount must be a positive integer number of cents");
	const ref = options.fulfilmentRef;
	const pool = await authorityPool();
	if (!pool) {
		const store = await developmentFileStore();
		if (ref && developmentFulfilments.has(ref)) {
			const user = store.getUserByKey(apiKey);
			if (!user) throw new Error("User not found");
			return user;
		}
		const user = store.addCredits(apiKey, usdCents);
		if (ref) developmentFulfilments.add(ref);
		return user;
	}
	return withTransaction(pool, async (client) => {
		if (ref) {
			const claimed = await client.query(
				`INSERT INTO rep_stripe_fulfilments (checkout_session_id, api_key_hash)
				 VALUES ($1, $2) ON CONFLICT (checkout_session_id) DO NOTHING
				 RETURNING checkout_session_id`,
				[ref, userApiKeyLookupHash(apiKey)],
			);
			if (!claimed.rows.length) {
				const existing = await client.query<UserRow>(
					`SELECT ${USER_COLUMNS} FROM rep_users WHERE api_key_hash=$1`,
					[userApiKeyLookupHash(apiKey)],
				);
				if (!existing.rows[0]) throw new Error("User not found");
				return rowToUser(existing.rows[0]);
			}
		}
		const updated = await client.query<UserRow>(
			`UPDATE rep_users SET credits_cents=credits_cents+$2
			 WHERE api_key_hash=$1 RETURNING ${USER_COLUMNS}`,
			[userApiKeyLookupHash(apiKey), usdCents],
		);
		if (!updated.rows[0]) throw new Error("User not found");
		const user = rowToUser(updated.rows[0]);
		await recordMutation(client, user.id, "credits_added", {
			amountCents: usdCents,
		});
		return user;
	});
}

function monthsSince(cycleStart: string, now: Date): number {
	const start = new Date(cycleStart);
	return (
		(now.getFullYear() - start.getFullYear()) * 12 +
		(now.getMonth() - start.getMonth())
	);
}

function denied(reason: string, upgradeRequired: boolean): ConsumeResult {
	return { allowed: false, reason, upgradeRequired };
}

export async function consumeRequestAuthoritative(
	apiKey: string,
	op: PaygOp,
	multiplier = 1,
	repTier = "standard",
): Promise<ConsumeResult> {
	const pool = await authorityPool();
	if (!pool)
		return (await developmentFileStore()).consumeRequest(
			apiKey,
			op,
			multiplier,
			repTier,
		);
	return withTransaction(pool, async (client) => {
		const found = await client.query<UserRow>(
			`SELECT ${USER_COLUMNS} FROM rep_users WHERE api_key_hash=$1 FOR UPDATE`,
			[userApiKeyLookupHash(apiKey)],
		);
		if (!found.rows[0]) return denied("Unknown API key", false);
		const user = rowToUser(found.rows[0]);
		const now = new Date();
		if (monthsSince(user.billingCycleStart, now) >= 1) {
			user.readsUsed = 0;
			user.writesUsed = 0;
			user.billingCycleStart = now.toISOString();
		}
		const plan = PLANS[user.plan];
		const units = Math.max(1, Math.ceil(multiplier));
		const isRead = op === "read";
		const limit = isRead ? plan.reads : plan.writes;
		const used = isRead ? user.readsUsed : user.writesUsed;
		let result: ConsumeResult;
		if (used + units <= limit) {
			if (isRead) user.readsUsed += units;
			else user.writesUsed += units;
			result = {
				allowed: true,
				source: "subscription",
				units,
				multiplier,
				repTier,
				remaining: {
					reads:
						plan.reads === Infinity ? Infinity : plan.reads - user.readsUsed,
					writes:
						plan.writes === Infinity ? Infinity : plan.writes - user.writesUsed,
				},
			};
		} else {
			const costCents = Math.round(PAYG[op] * multiplier * 100);
			if (user.creditsCents < costCents) {
				return denied(
					`Quota exhausted (${used}/${limit}) and insufficient credits${
						multiplier > 1
							? ` — ${repTier} surcharge (${multiplier}×) requires ${units} units`
							: ""
					}`,
					true,
				);
			}
			user.creditsCents -= costCents;
			result = {
				allowed: true,
				source: "credits",
				units,
				multiplier,
				repTier,
				remaining: { creditsCents: user.creditsCents },
			};
		}
		await client.query(
			`UPDATE rep_users SET reads_used=$2,writes_used=$3,
			 billing_cycle_start=$4,credits_cents=$5 WHERE api_key_hash=$1`,
			[
				userApiKeyLookupHash(apiKey),
				user.readsUsed,
				user.writesUsed,
				user.billingCycleStart,
				user.creditsCents,
			],
		);
		await recordMutation(client, user.id, "quota_consumed", {
			op,
			source: result.allowed ? result.source : "none",
			units,
			multiplier,
			repTier,
		});
		return result;
	});
}

export async function consumeInferenceCreditsAuthoritative(
	apiKey: string,
	costCents: number,
): Promise<ConsumeResult> {
	if (!Number.isSafeInteger(costCents) || costCents < 0)
		throw new Error("Inference cost must be a non-negative integer");
	const pool = await authorityPool();
	if (!pool)
		return (await developmentFileStore()).consumeInferenceCredits(
			apiKey,
			costCents,
		);
	return withTransaction(pool, async (client) => {
		const found = await client.query<UserRow>(
			`SELECT ${USER_COLUMNS} FROM rep_users WHERE api_key_hash=$1 FOR UPDATE`,
			[userApiKeyLookupHash(apiKey)],
		);
		if (!found.rows[0]) return denied("Unknown API key", false);
		const user = rowToUser(found.rows[0]);
		let result: ConsumeResult;
		if (user.creditsCents >= costCents) {
			user.creditsCents -= costCents;
			await client.query(
				"UPDATE rep_users SET credits_cents=$2 WHERE api_key_hash=$1",
				[userApiKeyLookupHash(apiKey), user.creditsCents],
			);
			result = {
				allowed: true,
				source: "credits",
				units: 1,
				multiplier: 1,
				repTier: "inference",
				remaining: { creditsCents: user.creditsCents },
			};
		} else {
			const plan = PLANS[user.plan];
			if (plan.monthlyPrice === null || user.plan === "enterprise") {
				result = {
					allowed: true,
					source: "subscription",
					units: 1,
					multiplier: 1,
					repTier: "inference",
					remaining: { reads: Infinity, writes: Infinity },
				};
			} else {
				return denied(
					`Insufficient credits for inference ($${(costCents / 100).toFixed(4)} required, $${(user.creditsCents / 100).toFixed(2)} available)`,
					true,
				);
			}
		}
		await recordMutation(client, user.id, "inference_billed", {
			costCents,
			source: result.allowed ? result.source : "none",
		});
		return result;
	});
}
