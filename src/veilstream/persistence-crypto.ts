import {
	createCipheriv,
	createDecipheriv,
	createHmac,
	randomBytes,
} from "node:crypto";
import type { VaultStateSerial } from "./vault.js";

const ENVELOPE_VERSION = "vs-vault-aes256gcm-v1" as const;
const KEY_CONTEXT = "reputation-api:veilstream:redis:v1";

export type EncryptedVaultState = {
	version: typeof ENVELOPE_VERSION;
	sessionId: string;
	iv: string;
	authTag: string;
	ciphertext: string;
};

export class VeilStreamVaultIntegrityError extends Error {
	constructor(
		message = "VeilStream persisted vault failed integrity validation",
	) {
		super(message);
		this.name = "VeilStreamVaultIntegrityError";
	}
}

function requireSecret(secret: string): string {
	if (!secret.trim()) {
		throw new Error(
			"VEILSTREAM_SESSION_SECRET is required to encrypt persisted vault state",
		);
	}
	return secret;
}

function sessionKey(secret: string, sessionId: string): Buffer {
	return createHmac("sha256", requireSecret(secret))
		.update(`${KEY_CONTEXT}\u0000${sessionId}`, "utf8")
		.digest();
}

function associatedData(sessionId: string): Buffer {
	return Buffer.from(`${ENVELOPE_VERSION}\u0000${sessionId}`, "utf8");
}

export function isEncryptedVaultState(
	value: unknown,
): value is EncryptedVaultState {
	if (!value || typeof value !== "object") return false;
	const record = value as Record<string, unknown>;
	return (
		record.version === ENVELOPE_VERSION &&
		typeof record.sessionId === "string" &&
		typeof record.iv === "string" &&
		typeof record.authTag === "string" &&
		typeof record.ciphertext === "string"
	);
}

export function encryptVaultState(
	state: VaultStateSerial,
	secret: string,
): EncryptedVaultState {
	const iv = randomBytes(12);
	const cipher = createCipheriv(
		"aes-256-gcm",
		sessionKey(secret, state.sessionId),
		iv,
	);
	cipher.setAAD(associatedData(state.sessionId));
	const plaintext = Buffer.from(JSON.stringify(state), "utf8");
	const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
	return {
		version: ENVELOPE_VERSION,
		sessionId: state.sessionId,
		iv: iv.toString("base64url"),
		authTag: cipher.getAuthTag().toString("base64url"),
		ciphertext: ciphertext.toString("base64url"),
	};
}

export function decryptVaultState(
	envelope: EncryptedVaultState,
	expectedSessionId: string,
	secret: string,
): VaultStateSerial {
	if (envelope.sessionId !== expectedSessionId) {
		throw new VeilStreamVaultIntegrityError(
			"VeilStream vault session mismatch",
		);
	}
	try {
		const decipher = createDecipheriv(
			"aes-256-gcm",
			sessionKey(secret, expectedSessionId),
			Buffer.from(envelope.iv, "base64url"),
		);
		decipher.setAAD(associatedData(expectedSessionId));
		decipher.setAuthTag(Buffer.from(envelope.authTag, "base64url"));
		const plaintext = Buffer.concat([
			decipher.update(Buffer.from(envelope.ciphertext, "base64url")),
			decipher.final(),
		]);
		const parsed = JSON.parse(plaintext.toString("utf8")) as VaultStateSerial;
		if (parsed.sessionId !== expectedSessionId) {
			throw new Error("decrypted session mismatch");
		}
		return parsed;
	} catch (error) {
		if (error instanceof VeilStreamVaultIntegrityError) throw error;
		throw new VeilStreamVaultIntegrityError();
	}
}
