/**
 * Research MCP sign-ins (hosted Research MCP plan M4): what an assistant that
 * signed in with OAuth holds. claude.ai, ChatGPT, Claude Code and Codex sign a
 * person in through /research/oauth/*; each approval is a grant, and the grant
 * holds one access token (an hour) and one refresh token (30 days from its
 * last use). Refreshing replaces both. An access token works only at the
 * resource it was issued for, /research/mcp, and spends the account's Research
 * Chat credits exactly as a desk token does there.
 *
 * A refresh token is single-use. Presenting the one it replaced means it was
 * copied: after a short grace (a client retrying its own refresh), that
 * revokes the grant. Only hashes of tokens are kept. Production keeps grants
 * in PostgreSQL; development without a database and tests use memory.
 */

import { createHash, randomBytes } from "node:crypto";
import type { Pool } from "./pg-storage.js";

export const RESEARCH_OAUTH_ACCESS_PREFIX = "rmo_";
export const RESEARCH_OAUTH_REFRESH_PREFIX = "rmr_";

export type ResearchOAuthTokens = {
	grantId: string;
	accessToken: string;
	refreshToken: string;
	/** Seconds the access token lives. */
	expiresIn: number;
	scope: string;
};

export type ResearchOAuthGrant = {
	id: string;
	clientId: string;
	clientName: string;
	scope: string;
	createdAt: string;
	/** When its tokens were last issued: at sign-in or the latest refresh. */
	renewedAt: string;
};

export type ResearchOAuthStore = {
	/** A new grant for an account that approved a client; its first tokens. */
	create(input: {
		userId: string;
		clientId: string;
		clientName: string;
		scope: string;
		resource: string;
	}): Promise<ResearchOAuthTokens>;
	/** New tokens for a live refresh token of this client, or null. */
	refresh(
		refreshToken: string,
		clientId: string,
	): Promise<ResearchOAuthTokens | null>;
	/** The account and resource of a live access token, or null. */
	resolveAccess(
		accessToken: string,
	): Promise<{ userId: string; resource: string } | null>;
	/** This account's live grants, newest first. */
	list(userId: string): Promise<ResearchOAuthGrant[]>;
	/** Revokes one grant of this account; false when it has no such grant. */
	revoke(userId: string, id: string): Promise<boolean>;
	/** Revokes every grant of this account (account deletion); returns how many. */
	revokeAllForUser(userId: string): Promise<number>;
};

export type ResearchOAuthTimes = {
	accessTtlMs?: number;
	refreshTtlMs?: number;
	/** How long after a refresh the replaced token is only refused, not taken as copied. */
	reuseGraceMs?: number;
	now?: () => number;
};

const times = (t: ResearchOAuthTimes) => ({
	accessTtlMs: t.accessTtlMs ?? 60 * 60_000,
	refreshTtlMs: t.refreshTtlMs ?? 30 * 24 * 60 * 60_000,
	reuseGraceMs: t.reuseGraceMs ?? 60_000,
	now: t.now ?? Date.now,
});

const hashToken = (token: string) =>
	createHash("sha256").update(token).digest("hex");

const mintToken = (prefix: string) =>
	`${prefix}${randomBytes(32).toString("base64url")}`;

function plausible(token: string, prefix: string): boolean {
	return (
		typeof token === "string" &&
		token.startsWith(prefix) &&
		token.length > prefix.length + 20 &&
		token.length < 200
	);
}

/** A fresh access and refresh token pair, with the hashes that are stored. */
function mintPair() {
	const accessToken = mintToken(RESEARCH_OAUTH_ACCESS_PREFIX);
	const refreshToken = mintToken(RESEARCH_OAUTH_REFRESH_PREFIX);
	return {
		accessToken,
		refreshToken,
		accessHash: hashToken(accessToken),
		refreshHash: hashToken(refreshToken),
	};
}

type Row = {
	id: string;
	userId: string;
	clientId: string;
	clientName: string;
	scope: string;
	resource: string;
	accessHash: string;
	accessExpiresAt: number;
	refreshHash: string;
	previousRefreshHash?: string;
	rotatedAt?: number;
	refreshExpiresAt: number;
	createdAt: number;
	renewedAt: number;
};

const grantOf = (row: Row): ResearchOAuthGrant => ({
	id: row.id,
	clientId: row.clientId,
	clientName: row.clientName,
	scope: row.scope,
	createdAt: new Date(row.createdAt).toISOString(),
	renewedAt: new Date(row.renewedAt).toISOString(),
});

export function memoryResearchOAuthStore(
	options: ResearchOAuthTimes = {},
): ResearchOAuthStore {
	const t = times(options);
	const rows = new Map<string, Row>();
	const tokens = (row: Row, pair: ReturnType<typeof mintPair>) => ({
		grantId: row.id,
		accessToken: pair.accessToken,
		refreshToken: pair.refreshToken,
		expiresIn: Math.floor(t.accessTtlMs / 1_000),
		scope: row.scope,
	});
	const live = (row: Row) => row.refreshExpiresAt > t.now();
	return {
		async create(input) {
			if (!input.userId) throw new Error("Account is required");
			const now = t.now();
			for (const [id, row] of rows)
				if (row.userId === input.userId && !live(row)) rows.delete(id);
			const pair = mintPair();
			const row: Row = {
				id: `rog_${randomBytes(9).toString("hex")}`,
				...input,
				accessHash: pair.accessHash,
				accessExpiresAt: now + t.accessTtlMs,
				refreshHash: pair.refreshHash,
				refreshExpiresAt: now + t.refreshTtlMs,
				createdAt: now,
				renewedAt: now,
			};
			rows.set(row.id, row);
			return tokens(row, pair);
		},
		async refresh(refreshToken, clientId) {
			if (!plausible(refreshToken, RESEARCH_OAUTH_REFRESH_PREFIX)) return null;
			const hash = hashToken(refreshToken);
			const now = t.now();
			for (const row of rows.values()) {
				if (row.refreshHash === hash) {
					if (row.clientId !== clientId) return null;
					if (!live(row)) {
						rows.delete(row.id);
						return null;
					}
					const pair = mintPair();
					row.previousRefreshHash = hash;
					row.rotatedAt = now;
					row.accessHash = pair.accessHash;
					row.accessExpiresAt = now + t.accessTtlMs;
					row.refreshHash = pair.refreshHash;
					row.refreshExpiresAt = now + t.refreshTtlMs;
					row.renewedAt = now;
					return tokens(row, pair);
				}
				if (row.previousRefreshHash === hash) {
					if (now - (row.rotatedAt ?? now) > t.reuseGraceMs)
						rows.delete(row.id);
					return null;
				}
			}
			return null;
		},
		async resolveAccess(accessToken) {
			if (!plausible(accessToken, RESEARCH_OAUTH_ACCESS_PREFIX)) return null;
			const hash = hashToken(accessToken);
			for (const row of rows.values())
				if (row.accessHash === hash)
					return row.accessExpiresAt > t.now()
						? { userId: row.userId, resource: row.resource }
						: null;
			return null;
		},
		async list(userId) {
			return [...rows.values()]
				.filter((row) => row.userId === userId && live(row))
				.sort((a, b) => b.createdAt - a.createdAt)
				.map(grantOf);
		},
		async revoke(userId, id) {
			const row = rows.get(id);
			if (!row || row.userId !== userId) return false;
			rows.delete(id);
			return true;
		},
		async revokeAllForUser(userId) {
			let count = 0;
			for (const [id, row] of rows)
				if (row.userId === userId) {
					rows.delete(id);
					count++;
				}
			return count;
		},
	};
}

export async function prepareResearchOAuthTable(pool: Pool): Promise<void> {
	await pool.query(`
		CREATE TABLE IF NOT EXISTS sentinel_research_oauth_grants (
			id text PRIMARY KEY,
			user_id text NOT NULL,
			client_id text NOT NULL,
			client_name text NOT NULL,
			scope text NOT NULL,
			resource text NOT NULL,
			access_hash text NOT NULL UNIQUE,
			access_expires_at timestamptz NOT NULL,
			refresh_hash text NOT NULL UNIQUE,
			previous_refresh_hash text,
			rotated_at timestamptz,
			refresh_expires_at timestamptz NOT NULL,
			created_at timestamptz NOT NULL,
			renewed_at timestamptz NOT NULL
		);
		CREATE INDEX IF NOT EXISTS sentinel_research_oauth_grants_user
			ON sentinel_research_oauth_grants (user_id);
		CREATE INDEX IF NOT EXISTS sentinel_research_oauth_grants_previous
			ON sentinel_research_oauth_grants (previous_refresh_hash);
		REVOKE ALL ON sentinel_research_oauth_grants FROM PUBLIC;
	`);
}

type PgRow = {
	id: string;
	client_id: string;
	client_name: string;
	scope: string;
	created_at: Date;
	renewed_at: Date;
};

/** Call prepareResearchOAuthTable once at start-up first. */
export function pgResearchOAuthStore(
	pool: Pool,
	options: ResearchOAuthTimes = {},
): ResearchOAuthStore {
	const t = times(options);
	const at = (ms: number) => new Date(ms);
	const expiresIn = Math.floor(t.accessTtlMs / 1_000);
	return {
		async create(input) {
			if (!input.userId) throw new Error("Account is required");
			const now = t.now();
			await pool.query(
				"DELETE FROM sentinel_research_oauth_grants WHERE user_id = $1 AND refresh_expires_at <= $2",
				[input.userId, at(now)],
			);
			const pair = mintPair();
			const id = `rog_${randomBytes(9).toString("hex")}`;
			await pool.query(
				`INSERT INTO sentinel_research_oauth_grants
					(id, user_id, client_id, client_name, scope, resource, access_hash,
					 access_expires_at, refresh_hash, refresh_expires_at, created_at, renewed_at)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)`,
				[
					id,
					input.userId,
					input.clientId,
					input.clientName,
					input.scope,
					input.resource,
					pair.accessHash,
					at(now + t.accessTtlMs),
					pair.refreshHash,
					at(now + t.refreshTtlMs),
					at(now),
				],
			);
			return {
				grantId: id,
				accessToken: pair.accessToken,
				refreshToken: pair.refreshToken,
				expiresIn,
				scope: input.scope,
			};
		},
		async refresh(refreshToken, clientId) {
			if (!plausible(refreshToken, RESEARCH_OAUTH_REFRESH_PREFIX)) return null;
			const hash = hashToken(refreshToken);
			const now = t.now();
			const pair = mintPair();
			// One statement, so two refreshes with the same token cannot both win.
			const rotated = await pool.query<{ id: string; scope: string }>(
				`UPDATE sentinel_research_oauth_grants
				 SET previous_refresh_hash = refresh_hash, rotated_at = $3,
				     access_hash = $4, access_expires_at = $5,
				     refresh_hash = $6, refresh_expires_at = $7, renewed_at = $3
				 WHERE refresh_hash = $1 AND client_id = $2 AND refresh_expires_at > $3
				 RETURNING id, scope`,
				[
					hash,
					clientId,
					at(now),
					pair.accessHash,
					at(now + t.accessTtlMs),
					pair.refreshHash,
					at(now + t.refreshTtlMs),
				],
			);
			const row = rotated.rows[0];
			if (row)
				return {
					grantId: row.id,
					accessToken: pair.accessToken,
					refreshToken: pair.refreshToken,
					expiresIn,
					scope: row.scope,
				};
			await pool.query(
				"DELETE FROM sentinel_research_oauth_grants WHERE refresh_hash = $1 AND refresh_expires_at <= $2",
				[hash, at(now)],
			);
			// The token this grant's refresh replaced, past the grace: it was copied.
			await pool.query(
				"DELETE FROM sentinel_research_oauth_grants WHERE previous_refresh_hash = $1 AND rotated_at < $2",
				[hash, at(now - t.reuseGraceMs)],
			);
			return null;
		},
		async resolveAccess(accessToken) {
			if (!plausible(accessToken, RESEARCH_OAUTH_ACCESS_PREFIX)) return null;
			const found = await pool.query<{ user_id: string; resource: string }>(
				"SELECT user_id, resource FROM sentinel_research_oauth_grants WHERE access_hash = $1 AND access_expires_at > $2",
				[hashToken(accessToken), at(t.now())],
			);
			const row = found.rows[0];
			return row ? { userId: row.user_id, resource: row.resource } : null;
		},
		async list(userId) {
			const found = await pool.query<PgRow>(
				`SELECT id, client_id, client_name, scope, created_at, renewed_at
				 FROM sentinel_research_oauth_grants
				 WHERE user_id = $1 AND refresh_expires_at > $2
				 ORDER BY created_at DESC`,
				[userId, at(t.now())],
			);
			return found.rows.map((row) => ({
				id: row.id,
				clientId: row.client_id,
				clientName: row.client_name,
				scope: row.scope,
				createdAt: row.created_at.toISOString(),
				renewedAt: row.renewed_at.toISOString(),
			}));
		},
		async revoke(userId, id) {
			const gone = await pool.query(
				"DELETE FROM sentinel_research_oauth_grants WHERE id = $1 AND user_id = $2 RETURNING id",
				[id, userId],
			);
			return gone.rows.length > 0;
		},
		async revokeAllForUser(userId) {
			const gone = await pool.query(
				"DELETE FROM sentinel_research_oauth_grants WHERE user_id = $1 RETURNING id",
				[userId],
			);
			return gone.rows.length;
		},
	};
}
