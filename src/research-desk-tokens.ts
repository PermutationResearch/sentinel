/**
 * Desk tokens: the credential a Research Chat desk uses to reach the model
 * proxy. A desk runs code its model writes, so it never holds a model
 * provider's key or the account's own API key. Its token only lets the proxy
 * spend that account's Research Chat credits, and it can be revoked alone.
 *
 * Only a hash of each token is kept; the token itself is shown once, when it
 * is issued. Production keeps them in PostgreSQL; development without a
 * database and tests use memory.
 */

import { createHash, randomBytes } from "node:crypto";
import type { Pool } from "./pg-storage.js";

export type ResearchDeskTokenStore = {
	/** A new token for this account; the token is returned only here. */
	issue(userId: string): Promise<{ id: string; token: string }>;
	/** The account a live token belongs to, or null. */
	resolve(token: string): Promise<string | null>;
	/** Revokes one of this account's tokens; false when it has no such token. */
	revoke(userId: string, id: string): Promise<boolean>;
	/** Revokes every token of this account (account deletion); returns how many. */
	revokeAllForUser(userId: string): Promise<number>;
};

/** Every desk token starts with this, so a leaked one is recognisable. */
export const RESEARCH_DESK_TOKEN_PREFIX = "rdt_";

function hashToken(token: string): string {
	return createHash("sha256").update(token).digest("hex");
}

function mint(): { id: string; token: string; hash: string } {
	const token = `${RESEARCH_DESK_TOKEN_PREFIX}${randomBytes(32).toString("base64url")}`;
	return {
		id: `rdk_${randomBytes(9).toString("hex")}`,
		token,
		hash: hashToken(token),
	};
}

/** Cheap shape check before any lookup. */
function plausible(token: string): boolean {
	return (
		typeof token === "string" &&
		token.startsWith(RESEARCH_DESK_TOKEN_PREFIX) &&
		token.length > RESEARCH_DESK_TOKEN_PREFIX.length + 20 &&
		token.length < 200
	);
}

export function memoryResearchDeskTokenStore(): ResearchDeskTokenStore {
	const byHash = new Map<string, { id: string; userId: string }>();
	return {
		async issue(userId) {
			if (!userId) throw new Error("Account is required");
			const { id, token, hash } = mint();
			byHash.set(hash, { id, userId });
			return { id, token };
		},
		async resolve(token) {
			if (!plausible(token)) return null;
			return byHash.get(hashToken(token))?.userId ?? null;
		},
		async revoke(userId, id) {
			for (const [hash, entry] of byHash)
				if (entry.id === id && entry.userId === userId) {
					byHash.delete(hash);
					return true;
				}
			return false;
		},
		async revokeAllForUser(userId) {
			let count = 0;
			for (const [hash, entry] of byHash)
				if (entry.userId === userId) {
					byHash.delete(hash);
					count++;
				}
			return count;
		},
	};
}

export async function prepareResearchDeskTokenTable(pool: Pool): Promise<void> {
	await pool.query(`
		CREATE TABLE IF NOT EXISTS sentinel_research_desk_tokens (
			id text PRIMARY KEY,
			user_id text NOT NULL,
			token_hash text NOT NULL UNIQUE,
			created_at timestamptz NOT NULL DEFAULT now()
		);
		CREATE INDEX IF NOT EXISTS sentinel_research_desk_tokens_user
			ON sentinel_research_desk_tokens (user_id);
		REVOKE ALL ON sentinel_research_desk_tokens FROM PUBLIC;
	`);
}

/** Call prepareResearchDeskTokenTable once at start-up first. */
export function pgResearchDeskTokenStore(pool: Pool): ResearchDeskTokenStore {
	return {
		async issue(userId) {
			if (!userId) throw new Error("Account is required");
			const { id, token, hash } = mint();
			await pool.query(
				`INSERT INTO sentinel_research_desk_tokens (id, user_id, token_hash)
				 VALUES ($1, $2, $3)`,
				[id, userId, hash],
			);
			return { id, token };
		},
		async resolve(token) {
			if (!plausible(token)) return null;
			const row = await pool.query<{ user_id: string }>(
				"SELECT user_id FROM sentinel_research_desk_tokens WHERE token_hash = $1",
				[hashToken(token)],
			);
			return row.rows[0]?.user_id ?? null;
		},
		async revoke(userId, id) {
			const gone = await pool.query(
				"DELETE FROM sentinel_research_desk_tokens WHERE id = $1 AND user_id = $2 RETURNING id",
				[id, userId],
			);
			return gone.rows.length > 0;
		},
		async revokeAllForUser(userId) {
			const gone = await pool.query(
				"DELETE FROM sentinel_research_desk_tokens WHERE user_id = $1 RETURNING id",
				[userId],
			);
			return gone.rows.length;
		},
	};
}
