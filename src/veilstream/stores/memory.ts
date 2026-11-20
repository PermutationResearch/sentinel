import type { VaultState } from "../vault.js";
import type { SessionStore } from "./base.js";

interface Entry {
	vault: VaultState;
	expiresAt: number; // epoch ms, Infinity if no TTL
}

export class InMemoryStore implements SessionStore {
	private readonly map = new Map<string, Entry>();

	async load(sessionId: string): Promise<VaultState | null> {
		const entry = this.map.get(sessionId);
		if (!entry) return null;
		if (Date.now() > entry.expiresAt) {
			this.map.delete(sessionId);
			return null;
		}
		return entry.vault;
	}

	async save(vault: VaultState, ttlSeconds?: number): Promise<void> {
		const expiresAt = ttlSeconds ? Date.now() + ttlSeconds * 1000 : Infinity;
		this.map.set(vault.sessionId, { vault, expiresAt });
	}

	async delete(sessionId: string): Promise<void> {
		this.map.delete(sessionId);
	}

	/** Remove expired entries (call periodically if long-lived). */
	purgeExpired(): void {
		const now = Date.now();
		for (const [id, entry] of this.map) {
			if (now > entry.expiresAt) this.map.delete(id);
		}
	}
}
