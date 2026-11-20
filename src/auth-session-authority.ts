import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import {
	dashboardHmacSecret,
	readDashboardSession,
	signDashboardSession,
} from "./helpers/dashboard-session.js";
import { getPgPool, type Pool, type PoolClient } from "./pg-storage.js";

export type AuthSessionMethod = "api_key" | "privy" | "enterprise";
export type AuthAssuranceLevel = "aal1" | "aal2";

export type AuthSession = {
	sessionId: string;
	userId: string;
	authMethod: AuthSessionMethod;
	assuranceLevel: AuthAssuranceLevel;
	mfaVerifiedAt: string | null;
	createdAt: string;
	lastSeenAt: string;
	expiresAt: string;
	idleExpiresAt: string;
	revokedAt: string | null;
	rotatedFrom: string | null;
};

type AuthSessionRow = {
	session_id: string;
	user_id: string;
	auth_method: AuthSessionMethod;
	assurance_level: AuthAssuranceLevel;
	mfa_verified_at: string | null;
	created_at: string;
	last_seen_at: string;
	expires_at: string;
	idle_expires_at: string;
	revoked_at: string | null;
	rotated_from: string | null;
};

export type AuthAuditAction =
	| "session_issued"
	| "session_rotated"
	| "session_revoked"
	| "sessions_revoked"
	| "mfa_enrolled"
	| "mfa_verified"
	| "mfa_recovery_used"
	| "mfa_revoked"
	| "privy_linked"
	| "privy_unlinked";

const ABSOLUTE_TTL_MS = boundedMs(
	process.env.DASHBOARD_SESSION_TTL_MS,
	8 * 60 * 60_000,
	60 * 60_000,
	30 * 24 * 60 * 60_000,
);
const IDLE_TTL_MS = boundedMs(
	process.env.DASHBOARD_SESSION_IDLE_TTL_MS,
	60 * 60_000,
	5 * 60_000,
	24 * 60 * 60_000,
);
const TOUCH_INTERVAL_MS = boundedMs(
	process.env.DASHBOARD_SESSION_TOUCH_INTERVAL_MS,
	5 * 60_000,
	30_000,
	60 * 60_000,
);

function boundedMs(
	raw: string | undefined,
	fallback: number,
	minimum: number,
	maximum: number,
): number {
	const parsed = Number(raw ?? fallback);
	if (!Number.isFinite(parsed)) return fallback;
	return Math.max(minimum, Math.min(maximum, Math.trunc(parsed)));
}

async function authoritativePool(): Promise<Pool | null> {
	const pool = await getPgPool();
	if (pool) return pool;
	if (process.env.DEV_MODE === "true" && !process.env.DATABASE_URL?.trim())
		return null;
	throw new Error("PostgreSQL session authority is unavailable");
}

function opaqueSessionToken(): string {
	return `rps_${randomBytes(32).toString("base64url")}`;
}

function sessionTokenHash(token: string): string {
	return createHmac("sha256", dashboardHmacSecret())
		.update(`v2:opaque-session:${token}`)
		.digest("hex");
}

function contextHash(kind: "ip" | "ua", value?: string): string | null {
	const normalized = value?.trim();
	if (!normalized) return null;
	return createHmac("sha256", dashboardHmacSecret())
		.update(`v1:session-${kind}:${normalized}`)
		.digest("hex");
}

function rowToSession(row: AuthSessionRow): AuthSession {
	return {
		sessionId: row.session_id,
		userId: row.user_id,
		authMethod: row.auth_method,
		assuranceLevel: row.assurance_level,
		mfaVerifiedAt: row.mfa_verified_at
			? new Date(row.mfa_verified_at).toISOString()
			: null,
		createdAt: new Date(row.created_at).toISOString(),
		lastSeenAt: new Date(row.last_seen_at).toISOString(),
		expiresAt: new Date(row.expires_at).toISOString(),
		idleExpiresAt: new Date(row.idle_expires_at).toISOString(),
		revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
		rotatedFrom: row.rotated_from,
	};
}

async function inTransaction<T>(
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

function authAuditHash(
	previousEventHash: string | null,
	body: Record<string, unknown>,
): string {
	return createHash("sha256")
		.update(previousEventHash ?? "rep:auth-audit:genesis:v1")
		.update("\n")
		.update(JSON.stringify(body))
		.digest("hex");
}

export async function appendAuthenticationAudit(
	client: PoolClient,
	input: {
		userId: string;
		sessionId?: string;
		action: AuthAuditAction;
		actorRef: string;
		payload?: Record<string, unknown>;
	},
): Promise<void> {
	await client.query(
		"SELECT pg_advisory_xact_lock(hashtext('rep_auth_audit_chain'))",
	);
	const previous = await client.query<{ event_hash: string }>(
		"SELECT event_hash FROM rep_auth_audit ORDER BY sequence DESC LIMIT 1",
	);
	const previousEventHash = previous.rows[0]?.event_hash ?? null;
	const eventId = randomUUID();
	const body = {
		eventId,
		userId: input.userId,
		sessionId: input.sessionId ?? null,
		action: input.action,
		actorRef: input.actorRef,
		payload: input.payload ?? {},
	};
	const eventHash = authAuditHash(previousEventHash, body);
	await client.query(
		`INSERT INTO rep_auth_audit
		 (event_id,user_id,session_id,action,actor_ref,payload,
		  previous_event_hash,event_hash)
		 VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8)`,
		[
			eventId,
			input.userId,
			input.sessionId ?? null,
			input.action,
			input.actorRef,
			JSON.stringify(input.payload ?? {}),
			previousEventHash,
			eventHash,
		],
	);
	await client.query(
		`INSERT INTO rep_security_outbox
		 (outbox_id,tenant_id,aggregate_type,aggregate_id,topic,payload,idempotency_key)
		 VALUES ($1,$2,'auth_session',$3,$4,$5::jsonb,$6)`,
		[
			randomUUID(),
			input.userId,
			input.sessionId ?? input.userId,
			`security.auth.${input.action.replaceAll("_", "-")}`,
			JSON.stringify({
				eventId,
				userId: input.userId,
				sessionId: input.sessionId ?? null,
				action: input.action,
				eventHash,
			}),
			`auth-audit:${eventId}`,
		],
	);
}

export async function issueAuthSession(input: {
	userId: string;
	authMethod: AuthSessionMethod;
	assuranceLevel?: AuthAssuranceLevel;
	mfaVerifiedAt?: string;
	ip?: string;
	userAgent?: string;
}): Promise<{ token: string; session: AuthSession }> {
	const pool = await authoritativePool();
	const now = Date.now();
	if (!pool) {
		const expiresAt = now + ABSOLUTE_TTL_MS;
		return {
			token: signDashboardSession(expiresAt, input.userId),
			session: {
				sessionId: `dev_${randomUUID()}`,
				userId: input.userId,
				authMethod: input.authMethod,
				assuranceLevel: input.assuranceLevel ?? "aal1",
				mfaVerifiedAt: input.mfaVerifiedAt ?? null,
				createdAt: new Date(now).toISOString(),
				lastSeenAt: new Date(now).toISOString(),
				expiresAt: new Date(expiresAt).toISOString(),
				idleExpiresAt: new Date(
					Math.min(expiresAt, now + IDLE_TTL_MS),
				).toISOString(),
				revokedAt: null,
				rotatedFrom: null,
			},
		};
	}
	const token = opaqueSessionToken();
	const sessionId = randomUUID();
	const expiresAt = new Date(now + ABSOLUTE_TTL_MS);
	const idleExpiresAt = new Date(
		Math.min(expiresAt.getTime(), now + IDLE_TTL_MS),
	);
	return inTransaction(pool, async (client) => {
		const user = await client.query<{ id: string }>(
			"SELECT id FROM rep_users WHERE id=$1 LIMIT 1",
			[input.userId],
		);
		if (!user.rows[0]) throw new Error("Session user does not exist");
		const inserted = await client.query<AuthSessionRow>(
			`INSERT INTO rep_auth_sessions
			 (session_id,token_hash,user_id,auth_method,assurance_level,mfa_verified_at,
			  ip_hash,user_agent_hash,expires_at,idle_expires_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			 RETURNING *`,
			[
				sessionId,
				sessionTokenHash(token),
				input.userId,
				input.authMethod,
				input.assuranceLevel ?? "aal1",
				input.mfaVerifiedAt ?? null,
				contextHash("ip", input.ip),
				contextHash("ua", input.userAgent),
				expiresAt.toISOString(),
				idleExpiresAt.toISOString(),
			],
		);
		await appendAuthenticationAudit(client, {
			userId: input.userId,
			sessionId,
			action: "session_issued",
			actorRef: `user:${input.userId}`,
			payload: {
				authMethod: input.authMethod,
				assuranceLevel: input.assuranceLevel ?? "aal1",
				expiresAt: expiresAt.toISOString(),
			},
		});
		return { token, session: rowToSession(inserted.rows[0]) };
	});
}

export async function readAuthSession(
	token: string | undefined,
	options?: { touch?: boolean },
): Promise<AuthSession | null> {
	if (!token) return null;
	const pool = await authoritativePool();
	if (!pool) {
		const legacy = readDashboardSession(token);
		if (!legacy) return null;
		const now = new Date().toISOString();
		return {
			sessionId: `dev_${sessionTokenHash(token).slice(0, 24)}`,
			userId: legacy.userId,
			authMethod: "api_key",
			assuranceLevel: "aal1",
			mfaVerifiedAt: null,
			createdAt: now,
			lastSeenAt: now,
			expiresAt: new Date(legacy.expiresAtMs).toISOString(),
			idleExpiresAt: new Date(legacy.expiresAtMs).toISOString(),
			revokedAt: null,
			rotatedFrom: null,
		};
	}
	if (!token.startsWith("rps_")) return null;
	const result = await pool.query<AuthSessionRow>(
		`SELECT * FROM rep_auth_sessions
		 WHERE token_hash=$1 AND revoked_at IS NULL
		   AND expires_at>now() AND idle_expires_at>now()`,
		[sessionTokenHash(token)],
	);
	const row = result.rows[0];
	if (!row) return null;
	if (options?.touch !== false) {
		await pool.query(
			`UPDATE rep_auth_sessions
			 SET last_seen_at=now(),
			     idle_expires_at=LEAST(expires_at,now()+($2::int*interval '1 millisecond'))
			 WHERE session_id=$1
			   AND last_seen_at<now()-($3::int*interval '1 millisecond')`,
			[row.session_id, IDLE_TTL_MS, TOUCH_INTERVAL_MS],
		);
	}
	return rowToSession(row);
}

export async function markAuthSessionMfaVerified(
	token: string,
	userId: string,
): Promise<AuthSession | null> {
	const pool = await authoritativePool();
	if (!pool) {
		const current = await readAuthSession(token, { touch: false });
		return current && current.userId === userId
			? {
					...current,
					assuranceLevel: "aal2",
					mfaVerifiedAt: new Date().toISOString(),
				}
			: null;
	}
	const result = await pool.query<AuthSessionRow>(
		`UPDATE rep_auth_sessions
		 SET assurance_level='aal2',mfa_verified_at=now(),last_seen_at=now()
		 WHERE token_hash=$1 AND user_id=$2 AND revoked_at IS NULL
		   AND expires_at>now() AND idle_expires_at>now()
		 RETURNING *`,
		[sessionTokenHash(token), userId],
	);
	return result.rows[0] ? rowToSession(result.rows[0]) : null;
}

export async function revokeAuthSession(
	token: string | undefined,
	input: { actorRef: string; reason: string },
): Promise<boolean> {
	if (!token) return false;
	const pool = await authoritativePool();
	if (!pool) return Boolean(readDashboardSession(token));
	const reason = input.reason.trim();
	if (!reason) throw new Error("Session revocation reason is required");
	return inTransaction(pool, async (client) => {
		const revoked = await client.query<AuthSessionRow>(
			`UPDATE rep_auth_sessions
			 SET revoked_at=now(),revocation_reason=$2
			 WHERE token_hash=$1 AND revoked_at IS NULL
			 RETURNING *`,
			[sessionTokenHash(token), reason.slice(0, 500)],
		);
		const row = revoked.rows[0];
		if (!row) return false;
		await appendAuthenticationAudit(client, {
			userId: row.user_id,
			sessionId: row.session_id,
			action: "session_revoked",
			actorRef: input.actorRef,
			payload: { reason },
		});
		return true;
	});
}

export async function revokeUserSessions(input: {
	userId: string;
	actorRef: string;
	reason: string;
	exceptSessionId?: string;
}): Promise<number> {
	const pool = await authoritativePool();
	if (!pool) return 0;
	const reason = input.reason.trim();
	if (!reason) throw new Error("Session revocation reason is required");
	return inTransaction(pool, async (client) => {
		const revoked = await client.query<{ session_id: string }>(
			`UPDATE rep_auth_sessions
			 SET revoked_at=now(),revocation_reason=$2
			 WHERE user_id=$1 AND revoked_at IS NULL
			   AND ($3::uuid IS NULL OR session_id<>$3::uuid)
			 RETURNING session_id`,
			[input.userId, reason.slice(0, 500), input.exceptSessionId ?? null],
		);
		if (revoked.rows.length > 0)
			await appendAuthenticationAudit(client, {
				userId: input.userId,
				action: "sessions_revoked",
				actorRef: input.actorRef,
				payload: { reason, count: revoked.rows.length },
			});
		return revoked.rows.length;
	});
}

export async function rotateAuthSession(
	token: string,
	input: { actorRef: string; ip?: string; userAgent?: string },
): Promise<{ token: string; session: AuthSession } | null> {
	const pool = await authoritativePool();
	if (!pool) {
		const current = await readAuthSession(token, { touch: false });
		if (!current) return null;
		return issueAuthSession({
			userId: current.userId,
			authMethod: current.authMethod,
			assuranceLevel: current.assuranceLevel,
			mfaVerifiedAt: current.mfaVerifiedAt ?? undefined,
			ip: input.ip,
			userAgent: input.userAgent,
		});
	}
	const nextToken = opaqueSessionToken();
	const nextSessionId = randomUUID();
	return inTransaction(pool, async (client) => {
		const currentResult = await client.query<AuthSessionRow>(
			`SELECT * FROM rep_auth_sessions
			 WHERE token_hash=$1 AND revoked_at IS NULL
			   AND expires_at>now() AND idle_expires_at>now()
			 FOR UPDATE`,
			[sessionTokenHash(token)],
		);
		const current = currentResult.rows[0];
		if (!current) return null;
		const now = Date.now();
		const expiresAt = new Date(now + ABSOLUTE_TTL_MS);
		const idleExpiresAt = new Date(
			Math.min(expiresAt.getTime(), now + IDLE_TTL_MS),
		);
		await client.query(
			`UPDATE rep_auth_sessions
			 SET revoked_at=now(),revocation_reason='rotated'
			 WHERE session_id=$1`,
			[current.session_id],
		);
		const inserted = await client.query<AuthSessionRow>(
			`INSERT INTO rep_auth_sessions
			 (session_id,token_hash,user_id,auth_method,assurance_level,mfa_verified_at,
			  ip_hash,user_agent_hash,expires_at,idle_expires_at,rotated_from)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
			 RETURNING *`,
			[
				nextSessionId,
				sessionTokenHash(nextToken),
				current.user_id,
				current.auth_method,
				current.assurance_level,
				current.mfa_verified_at,
				contextHash("ip", input.ip),
				contextHash("ua", input.userAgent),
				expiresAt.toISOString(),
				idleExpiresAt.toISOString(),
				current.session_id,
			],
		);
		await appendAuthenticationAudit(client, {
			userId: current.user_id,
			sessionId: nextSessionId,
			action: "session_rotated",
			actorRef: input.actorRef,
			payload: { rotatedFrom: current.session_id },
		});
		return { token: nextToken, session: rowToSession(inserted.rows[0]) };
	});
}

export async function listUserAuthSessions(
	userId: string,
): Promise<AuthSession[]> {
	const pool = await authoritativePool();
	if (!pool) return [];
	const result = await pool.query<AuthSessionRow>(
		`SELECT * FROM rep_auth_sessions
		 WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100`,
		[userId],
	);
	return result.rows.map(rowToSession);
}
