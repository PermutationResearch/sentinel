import {
	createCipheriv,
	createDecipheriv,
	createHash,
	randomBytes,
} from "node:crypto";

const PREFIX = "uak1:";
const DEV_MODE = process.env.DEV_MODE === "true";
const DEV_KEY = "development-user-authority-encryption-key";
let cachedKey: Buffer | undefined;

function encryptionKey(): Buffer {
	if (cachedKey) return cachedKey;
	const secret =
		process.env.USER_AUTHORITY_ENCRYPTION_KEY?.trim() ||
		(DEV_MODE ? DEV_KEY : "");
	if (secret.length < 32) {
		throw new Error(
			"USER_AUTHORITY_ENCRYPTION_KEY must contain at least 32 characters",
		);
	}
	cachedKey = createHash("sha256").update(secret).digest();
	return cachedKey;
}

export function userApiKeyLookupHash(apiKey: string): string {
	return createHash("sha256").update(apiKey).digest("hex");
}

export function encryptUserApiKey(apiKey: string): string {
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", encryptionKey(), iv);
	const ciphertext = Buffer.concat([
		cipher.update(apiKey, "utf8"),
		cipher.final(),
	]);
	const tag = cipher.getAuthTag();
	return `${PREFIX}${iv.toString("base64")}:${tag.toString("base64")}:${ciphertext.toString("base64")}`;
}

export function decryptUserApiKey(encrypted: string): string {
	if (!encrypted.startsWith(PREFIX))
		throw new Error("Legacy plaintext PostgreSQL user row requires migration");
	const [iv, tag, ciphertext] = encrypted.slice(PREFIX.length).split(":");
	if (!iv || !tag || !ciphertext)
		throw new Error("Malformed encrypted PostgreSQL API key");
	const decipher = createDecipheriv(
		"aes-256-gcm",
		encryptionKey(),
		Buffer.from(iv, "base64"),
	);
	decipher.setAuthTag(Buffer.from(tag, "base64"));
	return Buffer.concat([
		decipher.update(Buffer.from(ciphertext, "base64")),
		decipher.final(),
	]).toString("utf8");
}
