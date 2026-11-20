import type { VaultState } from "../vault.js";

export interface SessionStore {
	load(sessionId: string): Promise<VaultState | null>;
	save(vault: VaultState, ttlSeconds?: number): Promise<void>;
	delete(sessionId: string): Promise<void>;
}
