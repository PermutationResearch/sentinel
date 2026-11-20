/**
 * At-rest encryption for secret fields in the file-backed user store.
 *
 * data/users.json previously stored tenant API keys and email-verification
 * tokens in plaintext — a single leaked backup or misconfigured volume mount
 * exposed every tenant credential. Secret fields are now AES-256-GCM
 * encrypted before they touch disk; in-memory state stays plaintext so no
 * call site changes.
 *
 * Key material comes from USER_STORE_ENCRYPTION_KEY (any string; hashed to a
 * 32-byte key). Production startup rejects a missing value in
 * assertProductionEnv(); DEV_MODE falls back to a fixed dev key so local
 * stores survive restarts without configuration.
 *
 * Wire format: `encv1:<iv b64>:<authTag b64>:<ciphertext b64>`. Values
 * without the prefix are treated as legacy plaintext and pass through on
 * read, then get encrypted on the next persist (transparent migration).
 */

import {
	createCipheriv,
	createDecipheriv,
	createHash,
	randomBytes,
} from "node:crypto";

const PREFIX = "encv1:";
const DEV_MODE = process.env.DEV_MODE === "true";
const DEV_FALLBACK_KEY = "dev-user-store-encryption-key";

let cachedKey: Buffer | null | undefined;

function resolveKey(): Buffer | null {
	if (cachedKey !== undefined) return cachedKey;
	const secret =
		(process.env.USER_STORE_ENCRYPTION_KEY ?? "").trim() ||
		(DEV_MODE ? DEV_FALLBACK_KEY : "");
	cachedKey = secret ? createHash("sha256").update(secret).digest() : null;
	return cachedKey;
}

export function isEncryptedSecret(value: string): boolean {
	return value.startsWith(PREFIX);
}

export function encryptSecretField(plain: string): string {
	const key = resolveKey();
	if (!key) {
		throw new Error(
			"USER_STORE_ENCRYPTION_KEY is required to persist the user store outside DEV_MODE",
		);
	}
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", key, iv);
	const ciphertext = Buffer.concat([
		cipher.update(plain, "utf8"),
		cipher.final(),
	]);
	const tag = cipher.getAuthTag();
	return `${PREFIX}${iv.toString("base64")}:${tag.toString("base64")}:${ciphertext.toString("base64")}`;
}

/**
 * Decrypt a stored secret field. Legacy plaintext values (no prefix) pass
 * through unchanged so pre-encryption stores keep working.
 */
export function decryptSecretField(value: string): string {
	if (!isEncryptedSecret(value)) return value;
	const key = resolveKey();
	if (!key) {
		throw new Error(
			"USER_STORE_ENCRYPTION_KEY is required to read an encrypted user store",
		);
	}
	const [iv, tag, ciphertext] = value.slice(PREFIX.length).split(":");
	if (!iv || !tag || !ciphertext) {
		throw new Error("Malformed encrypted secret field in user store");
	}
	const decipher = createDecipheriv(
		"aes-256-gcm",
		key,
		Buffer.from(iv, "base64"),
	);
	decipher.setAuthTag(Buffer.from(tag, "base64"));
	try {
		return Buffer.concat([
			decipher.update(Buffer.from(ciphertext, "base64")),
			decipher.final(),
		]).toString("utf8");
	} catch {
		throw new Error(
			"Failed to decrypt user store secret — USER_STORE_ENCRYPTION_KEY does not match the key used to write this store",
		);
	}
}
