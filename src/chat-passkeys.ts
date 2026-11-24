/**
 * Passkeys for chat accounts.
 *
 * A passkey is kept by the person's password manager or device (Google
 * Password Manager, iCloud Keychain, 1Password, a security key). This server
 * keeps only what it needs to check a sign-in: the credential's id, its public
 * key and its use counter. Nothing stored here can be used to sign in.
 *
 * Production stores them in PostgreSQL; development without a database uses a
 * JSON file; tests use memory.
 */

import {
	assertSafeDbPath,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import type { Pool } from "./pg-storage.js";

export type ChatPasskey = {
	/** The credential id, base64url, as the browser reports it. */
	id: string;
	userId: string;
	/** COSE public key, base64url. */
	publicKey: string;
	counter: number;
	transports: string[];
	/** Whether the password manager syncs it across devices. */
	backedUp: boolean;
	createdAt: number;
	lastUsedAt: number | null;
};

export type ChatPasskeyStore = {
	add(passkey: ChatPasskey): Promise<void>;
	get(id: string): Promise<ChatPasskey | undefined>;
	listByUser(userId: string): Promise<ChatPasskey[]>;
	markUsed(id: string, counter: number, at: number): Promise<void>;
	/** Removes one of this account's passkeys; false when it has no such passkey. */
	remove(userId: string, id: string): Promise<boolean>;
	/** Removes every passkey of this account (account deletion); returns how many. */
	removeAllForUser(userId: string): Promise<number>;
};

/** Each account may keep this many passkeys. */
export const MAX_PASSKEYS_PER_ACCOUNT = 10;

export function memoryPasskeyStore(): ChatPasskeyStore {
	const byId = new Map<string, ChatPasskey>();
	return {
		async add(passkey) {
			if (byId.has(passkey.id)) throw new Error("passkey already registered");
			byId.set(passkey.id, { ...passkey });
		},
		async get(id) {
			const found = byId.get(id);
			return found ? { ...found } : undefined;
		},
		async listByUser(userId) {
			return [...byId.values()]
				.filter((passkey) => passkey.userId === userId)
				.map((passkey) => ({ ...passkey }));
		},
		async markUsed(id, counter, at) {
			const found = byId.get(id);
			if (found) byId.set(id, { ...found, counter, lastUsedAt: at });
		},
		async remove(userId, id) {
			const found = byId.get(id);
			if (!found || found.userId !== userId) return false;
			byId.delete(id);
			return true;
		},
		async removeAllForUser(userId) {
			let removed = 0;
			for (const [id, passkey] of byId)
				if (passkey.userId === userId) {
					byId.delete(id);
					removed += 1;
				}
			return removed;
		},
	};
}

/** Development only: one JSON file, rewritten under a lock on each change. */
export function filePasskeyStore(file: string): ChatPasskeyStore {
	assertSafeDbPath(file);
	const read = () => readJsonFile<ChatPasskey[]>(file, []);
	const change = (fn: (all: ChatPasskey[]) => ChatPasskey[]) =>
		withFileLock(file, () => writeJsonFileAtomic(file, fn(read())));
	return {
		async add(passkey) {
			await withFileLock(file, () => {
				const all = read();
				if (all.some((other) => other.id === passkey.id))
					throw new Error("passkey already registered");
				writeJsonFileAtomic(file, [...all, passkey]);
			});
		},
		async get(id) {
			return read().find((passkey) => passkey.id === id);
		},
		async listByUser(userId) {
			return read().filter((passkey) => passkey.userId === userId);
		},
		async markUsed(id, counter, at) {
			await change((all) =>
				all.map((passkey) =>
					passkey.id === id ? { ...passkey, counter, lastUsedAt: at } : passkey,
				),
			);
		},
		async remove(userId, id) {
			let removed = false;
			await change((all) =>
				all.filter((passkey) => {
					const match = passkey.id === id && passkey.userId === userId;
					if (match) removed = true;
					return !match;
				}),
			);
			return removed;
		},
		async removeAllForUser(userId) {
			let removed = 0;
			await change((all) =>
				all.filter((passkey) => {
					if (passkey.userId !== userId) return true;
					removed += 1;
					return false;
				}),
			);
			return removed;
		},
	};
}

type PasskeyRow = {
	credential_id: string;
	user_id: string;
	public_key: string;
	counter: string;
	transports: string[];
	backed_up: boolean;
	created_at: Date;
	last_used_at: Date | null;
};

const fromRow = (row: PasskeyRow): ChatPasskey => ({
	id: row.credential_id,
	userId: row.user_id,
	publicKey: row.public_key,
	counter: Number(row.counter),
	transports: row.transports,
	backedUp: row.backed_up,
	createdAt: row.created_at.getTime(),
	lastUsedAt: row.last_used_at ? row.last_used_at.getTime() : null,
});

export async function preparePasskeyTable(pool: Pool): Promise<void> {
	await pool.query(`
		CREATE TABLE IF NOT EXISTS sentinel_chat_passkeys (
			credential_id text PRIMARY KEY,
			user_id text NOT NULL,
			public_key text NOT NULL,
			counter bigint NOT NULL DEFAULT 0,
			transports text[] NOT NULL DEFAULT '{}',
			backed_up boolean NOT NULL DEFAULT false,
			created_at timestamptz NOT NULL DEFAULT now(),
			last_used_at timestamptz
		);
		CREATE INDEX IF NOT EXISTS sentinel_chat_passkeys_user
			ON sentinel_chat_passkeys (user_id);
		REVOKE ALL ON sentinel_chat_passkeys FROM PUBLIC;
	`);
}

/** Call preparePasskeyTable once at start-up first. */
export function pgPasskeyStore(pool: Pool): ChatPasskeyStore {
	const columns =
		"credential_id, user_id, public_key, counter, transports, backed_up, created_at, last_used_at";
	return {
		async add(passkey) {
			await pool.query(
				`INSERT INTO sentinel_chat_passkeys
				 (credential_id, user_id, public_key, counter, transports, backed_up, created_at)
				 VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7 / 1000.0))`,
				[
					passkey.id,
					passkey.userId,
					passkey.publicKey,
					passkey.counter,
					passkey.transports,
					passkey.backedUp,
					passkey.createdAt,
				],
			);
		},
		async get(id) {
			const result = await pool.query<PasskeyRow>(
				`SELECT ${columns} FROM sentinel_chat_passkeys WHERE credential_id = $1`,
				[id],
			);
			return result.rows[0] ? fromRow(result.rows[0]) : undefined;
		},
		async listByUser(userId) {
			const result = await pool.query<PasskeyRow>(
				`SELECT ${columns} FROM sentinel_chat_passkeys WHERE user_id = $1 ORDER BY created_at`,
				[userId],
			);
			return result.rows.map(fromRow);
		},
		async markUsed(id, counter, at) {
			await pool.query(
				`UPDATE sentinel_chat_passkeys
				 SET counter = $2, last_used_at = to_timestamp($3 / 1000.0)
				 WHERE credential_id = $1`,
				[id, counter, at],
			);
		},
		async remove(userId, id) {
			const result = await pool.query<{ credential_id: string }>(
				"DELETE FROM sentinel_chat_passkeys WHERE credential_id = $1 AND user_id = $2 RETURNING credential_id",
				[id, userId],
			);
			return result.rows.length > 0;
		},
		async removeAllForUser(userId) {
			const result = await pool.query(
				"DELETE FROM sentinel_chat_passkeys WHERE user_id = $1 RETURNING credential_id",
				[userId],
			);
			return result.rows.length;
		},
	};
}
