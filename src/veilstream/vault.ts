/**
 * Per-session vault: bidirectional real ↔ pseudonym mapping with PASP metadata.
 *
 * Direct TypeScript port of the Python veilstream vault.py.
 * Uses HMAC-SHA256 + base32 for provenance anchors that prevent false-attribution.
 */

import { createHmac, randomBytes } from "node:crypto";

import { VEILSTREAM_SESSION_SECRET } from "../config.js";

// ─── Session key derivation ───────────────────────────────────────────────────
// Keys are derived server-side from VEILSTREAM_SESSION_SECRET + sessionId so
// they are NEVER stored in Redis. An attacker with Redis access sees only the
// pseudonym mappings, not the HMAC key needed to forge PASP anchors.
const VAULT_SESSION_SECRET = VEILSTREAM_SESSION_SECRET;

export function deriveVaultSessionKey(sessionId: string): Buffer {
	return createHmac("sha256", VAULT_SESSION_SECRET).update(sessionId).digest();
}

// ─── Normalization ────────────────────────────────────────────────────────────

export function normalizeKey(label: string, value: string): string {
	const collapsed = value.trim().split(/\s+/).join(" ");
	return `${label}\x1f${collapsed.toLowerCase()}`;
}

// ─── PASP wire format ─────────────────────────────────────────────────────────

export const PASP_OPEN = "⟦"; // U+27E6
export const PASP_SEP = ":";
export const PASP_CLOSE = "⟧"; // U+27E7
export const PASP_DEFAULT_ANCHOR_LEN = 4;

// ─── Base32 (RFC 4648 lowercase, matching Python base64.b32encode().lower()) ──

const B32 = "abcdefghijklmnopqrstuvwxyz234567";

function base32Encode(buf: Buffer): string {
	let bits = 0,
		value = 0,
		out = "";
	for (const byte of buf) {
		value = (value << 8) | byte;
		bits += 8;
		while (bits >= 5) {
			out += B32[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	if (bits > 0) out += B32[(value << (5 - bits)) & 31];
	return out;
}

// ─── PASP anchor ──────────────────────────────────────────────────────────────

/**
 * Derive a short, LLM-friendly anchor from the session key and pseudonym.
 * HMAC-SHA256 → lowercase base32, truncated to `length` chars.
 * A 4-char anchor has 20 bits of entropy (32^4 = 1M combinations).
 */
export function computeAnchor(
	sessionKey: Buffer,
	pseudonym: string,
	length = PASP_DEFAULT_ANCHOR_LEN,
): string {
	if (length <= 0) throw new Error("anchor length must be positive");
	const digest = createHmac("sha256", sessionKey)
		.update(pseudonym, "utf8")
		.digest();
	return base32Encode(digest).slice(0, length);
}

export function wrapPasp(pseudonym: string, anchor: string): string {
	return `${PASP_OPEN}${anchor}${PASP_SEP}${pseudonym}${PASP_CLOSE}`;
}

// ─── Vault types ──────────────────────────────────────────────────────────────

export interface VaultEntry {
	label: string;
	real: string;
	pseudonym: string;
	reversible: boolean;
	createdAt: number;
}

// ─── Serialization (for Redis store) ─────────────────────────────────────────

export interface VaultStateSerial {
	sessionId: string;
	/** sessionKeyHex is intentionally omitted — key is derived server-side at load time. */
	realToEntry: Record<string, VaultEntry>;
	pseudoToReal: Record<string, string>;
	/** Sets serialized as string arrays */
	operatorState: Record<string, unknown>;
}

// ─── VaultState ───────────────────────────────────────────────────────────────

export class VaultState {
	readonly sessionId: string;
	sessionKey: Buffer;
	realToEntry = new Map<string, VaultEntry>();
	pseudoToReal = new Map<string, string>();
	/** Operator-held per-session state (date delta, used-name sets, etc.) */
	operatorState = new Map<string, unknown>();

	constructor(sessionId: string) {
		this.sessionId = sessionId;
		this.sessionKey = deriveVaultSessionKey(sessionId);
	}

	getPseudonym(label: string, real: string): string | null {
		return this.realToEntry.get(normalizeKey(label, real))?.pseudonym ?? null;
	}

	getEntry(label: string, real: string): VaultEntry | null {
		return this.realToEntry.get(normalizeKey(label, real)) ?? null;
	}

	remember(
		label: string,
		real: string,
		pseudonym: string,
		reversible: boolean,
	): void {
		const key = normalizeKey(label, real);
		const entry: VaultEntry = {
			label,
			real,
			pseudonym,
			reversible,
			createdAt: Date.now(),
		};
		this.realToEntry.set(key, entry);
		if (reversible) this.pseudoToReal.set(pseudonym, real);
	}

	reverseMap(): Record<string, string> {
		return Object.fromEntries(this.pseudoToReal);
	}

	/** PASP reverse map: ⟦anchor:pseudonym⟧ → real. Only reverses anchored forms. */
	anchoredReverseMap(
		anchorLength = PASP_DEFAULT_ANCHOR_LEN,
	): Record<string, string> {
		const out: Record<string, string> = {};
		for (const [pseudonym, real] of this.pseudoToReal) {
			const anchor = computeAnchor(this.sessionKey, pseudonym, anchorLength);
			out[wrapPasp(pseudonym, anchor)] = real;
		}
		return out;
	}

	anchorFor(pseudonym: string, length = PASP_DEFAULT_ANCHOR_LEN): string {
		return computeAnchor(this.sessionKey, pseudonym, length);
	}

	snapshot(): Record<string, Record<string, string>> {
		const out: Record<string, Record<string, string>> = {};
		for (const [key, entry] of this.realToEntry) {
			out[key] = {
				label: entry.label,
				real: entry.real,
				pseudonym: entry.pseudonym,
				reversible: String(entry.reversible),
			};
		}
		return out;
	}

	clear(opts: { rotateKey?: boolean } = {}): void {
		this.realToEntry.clear();
		this.pseudoToReal.clear();
		this.operatorState.clear();
		if (opts.rotateKey) {
			this.sessionKey = randomBytes(32);
		}
	}

	// ─── Serialization ──────────────────────────────────────────────────────────

	toSerial(): VaultStateSerial {
		const operatorState: Record<string, unknown> = {};
		for (const [k, v] of this.operatorState) {
			operatorState[k] = v instanceof Set ? [...v] : v;
		}
		return {
			sessionId: this.sessionId,
			// sessionKeyHex is NOT serialized — derived at load time from server secret.
			realToEntry: Object.fromEntries(this.realToEntry),
			pseudoToReal: Object.fromEntries(this.pseudoToReal),
			operatorState,
		};
	}

	static fromSerial(s: VaultStateSerial): VaultState {
		// Key is derived from sessionId + server secret, not stored.
		const v = new VaultState(s.sessionId);
		for (const [k, e] of Object.entries(s.realToEntry)) v.realToEntry.set(k, e);
		for (const [k, r] of Object.entries(s.pseudoToReal))
			v.pseudoToReal.set(k, r);
		for (const [k, val] of Object.entries(s.operatorState)) {
			v.operatorState.set(k, Array.isArray(val) ? new Set(val) : val);
		}
		return v;
	}
}
