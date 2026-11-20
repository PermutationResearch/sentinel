/**
 * RedisStore persists authenticated ciphertext only. Reversible mappings are
 * encrypted as one per-session AES-256-GCM envelope before they reach Redis.
 */

import {
	VEILSTREAM_REDIS_PREFIX,
	VEILSTREAM_SESSION_SECRET,
} from "../../config.js";
import { logger } from "../../logger.js";
import { inventoryStoredRecord } from "../../privacy/data-inventory.js";
import { redisDel, redisGet, redisSet } from "../../redis-cache.js";
import {
	decryptVaultState,
	encryptVaultState,
	isEncryptedVaultState,
} from "../persistence-crypto.js";
import { VaultState } from "../vault.js";
import type { SessionStore } from "./base.js";

const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000; // 24 h

export class RedisStore implements SessionStore {
	private readonly prefix: string;
	private readonly ttlMs: number;
	private readonly encryptionSecret: string;

	constructor(
		opts: {
			prefix?: string;
			ttlMs?: number;
			encryptionSecret?: string;
		} = {},
	) {
		this.prefix = opts.prefix ?? VEILSTREAM_REDIS_PREFIX;
		this.ttlMs = opts.ttlMs ?? DEFAULT_TTL_MS;
		this.encryptionSecret = opts.encryptionSecret ?? VEILSTREAM_SESSION_SECRET;
	}

	private key(sessionId: string) {
		return `${this.prefix}${sessionId}`;
	}

	async load(sessionId: string): Promise<VaultState | null> {
		const stored = await redisGet<unknown>(this.key(sessionId));
		if (!stored) return null;
		if (!isEncryptedVaultState(stored)) {
			await redisDel(this.key(sessionId));
			logger.warn(
				{ sessionId },
				"Deleted legacy plaintext VeilStream vault state",
			);
			return null;
		}
		const serial = decryptVaultState(stored, sessionId, this.encryptionSecret);
		return VaultState.fromSerial(serial);
	}

	async save(vault: VaultState, ttlSeconds?: number): Promise<void> {
		const ttl = ttlSeconds ? ttlSeconds * 1000 : this.ttlMs;
		const serial = vault.toSerial();
		inventoryStoredRecord("veilstream_reversible_vaults", serial);
		const encrypted = encryptVaultState(serial, this.encryptionSecret);
		await redisSet(this.key(vault.sessionId), encrypted, ttl);
	}

	async delete(sessionId: string): Promise<void> {
		await redisDel(this.key(sessionId));
	}
}
