import {
	createCipheriv,
	createDecipheriv,
	createHash,
	createHmac,
	randomBytes,
	randomUUID,
	timingSafeEqual,
} from "node:crypto";
import { appendAuthenticationAudit } from "./auth-session-authority.js";
import { getPgPool, type Pool, type PoolClient } from "./pg-storage.js";

export type MfaFactor = {
	factorId: string;
	userId: string;
	type: "totp";
	label: string | null;
	status: "pending" | "active" | "revoked";
	createdAt: string;
	verifiedAt: string | null;
	revokedAt: string | null;
};

type MfaFactorRow = {
	factor_id: string;
	user_id: string;
	factor_type: "totp";
	label: string | null;
	secret_ciphertext: string;
	status: "pending" | "active" | "revoked";
	created_at: string;
	verified_at: string | null;
	revoked_at: string | null;
	last_used_step: string | number | null;
};

const TOTP_PERIOD_SECONDS = 30;
const TOTP_DIGITS = 6;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

async function requirePool(): Promise<Pool> {
	const pool = await getPgPool();
	if (!pool) throw new Error("PostgreSQL MFA authority is unavailable");
	return pool;
}

function encryptionKey(): Buffer {
	const raw = (process.env.MFA_ENCRYPTION_KEY ?? "").trim();
	if (raw.length < 32)
		throw new Error("MFA_ENCRYPTION_KEY must contain at least 32 characters");
	return createHash("sha256").update(`mfa:v1:${raw}`).digest();
}

function encryptSecret(secret: string): string {
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", encryptionKey(), iv);
	const ciphertext = Buffer.concat([
		cipher.update(secret, "utf8"),
		cipher.final(),
	]);
	return `mfa1:${iv.toString("base64url")}:${cipher
		.getAuthTag()
		.toString("base64url")}:${ciphertext.toString("base64url")}`;
}

function decryptSecret(value: string): string {
	const [version, iv, tag, ciphertext] = value.split(":");
	if (version !== "mfa1" || !iv || !tag || !ciphertext)
		throw new Error("Malformed MFA secret ciphertext");
	const decipher = createDecipheriv(
		"aes-256-gcm",
		encryptionKey(),
		Buffer.from(iv, "base64url"),
	);
	decipher.setAuthTag(Buffer.from(tag, "base64url"));
	return Buffer.concat([
		decipher.update(Buffer.from(ciphertext, "base64url")),
		decipher.final(),
	]).toString("utf8");
}

function encodeBase32(bytes: Buffer): string {
	let bits = 0;
	let value = 0;
	let output = "";
	for (const byte of bytes) {
		value = (value << 8) | byte;
		bits += 8;
		while (bits >= 5) {
			output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
			bits -= 5;
		}
	}
	if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
	return output;
}

function decodeBase32(value: string): Buffer {
	let bits = 0;
	let accumulator = 0;
	const output: number[] = [];
	for (const character of value.toUpperCase().replace(/=+$/g, "")) {
		const index = BASE32_ALPHABET.indexOf(character);
		if (index < 0) throw new Error("Invalid base32 MFA secret");
		accumulator = (accumulator << 5) | index;
		bits += 5;
		if (bits >= 8) {
			output.push((accumulator >>> (bits - 8)) & 255);
			bits -= 8;
		}
	}
	return Buffer.from(output);
}

export function totpCodeAt(secret: string, atMs = Date.now()): string {
	const step = Math.floor(atMs / (TOTP_PERIOD_SECONDS * 1_000));
	const counter = Buffer.alloc(8);
	counter.writeBigUInt64BE(BigInt(step));
	const digest = createHmac("sha1", decodeBase32(secret))
		.update(counter)
		.digest();
	const offset = digest[digest.length - 1] & 15;
	const binary =
		((digest[offset] & 127) << 24) |
		((digest[offset + 1] & 255) << 16) |
		((digest[offset + 2] & 255) << 8) |
		(digest[offset + 3] & 255);
	return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, "0");
}

function matchingTotpStep(secret: string, code: string): number | null {
	if (!/^\d{6}$/.test(code)) return null;
	const currentStep = Math.floor(Date.now() / (TOTP_PERIOD_SECONDS * 1_000));
	for (const offset of [-1, 0, 1]) {
		const step = currentStep + offset;
		const expected = totpCodeAt(secret, step * TOTP_PERIOD_SECONDS * 1_000);
		if (
			timingSafeEqual(Buffer.from(code, "utf8"), Buffer.from(expected, "utf8"))
		)
			return step;
	}
	return null;
}

function recoveryCodeHash(code: string): string {
	return createHmac("sha256", encryptionKey())
		.update(`mfa-recovery:v1:${code.toUpperCase()}`)
		.digest("hex");
}

function generateRecoveryCodes(count = 10): string[] {
	return Array.from({ length: count }, () => {
		const raw = randomBytes(8).toString("hex").toUpperCase();
		return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12)}`;
	});
}

function rowToFactor(row: MfaFactorRow): MfaFactor {
	return {
		factorId: row.factor_id,
		userId: row.user_id,
		type: row.factor_type,
		label: row.label,
		status: row.status,
		createdAt: new Date(row.created_at).toISOString(),
		verifiedAt: row.verified_at
			? new Date(row.verified_at).toISOString()
			: null,
		revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
	};
}

async function inTransaction<T>(
	pool: Pool,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const client = await pool.connect();
	let began = false;
	try {
		await client.query("BEGIN");
		began = true;
		const result = await fn(client);
		await client.query("COMMIT");
		return result;
	} catch (error) {
		if (began) await client.query("ROLLBACK").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

export async function beginTotpEnrollment(input: {
	userId: string;
	actorRef: string;
	issuer: string;
	accountName: string;
	label?: string;
}): Promise<{ factor: MfaFactor; secret: string; otpauthUri: string }> {
	const pool = await requirePool();
	const secret = encodeBase32(randomBytes(20));
	const factorId = randomUUID();
	return inTransaction(pool, async (client) => {
		const active = await client.query<{ factor_id: string }>(
			"SELECT factor_id FROM rep_mfa_factors WHERE user_id=$1 AND status='active' LIMIT 1",
			[input.userId],
		);
		if (active.rows[0]) throw new Error("An active MFA factor already exists");
		await client.query(
			"UPDATE rep_mfa_factors SET status='revoked',revoked_at=now() WHERE user_id=$1 AND status='pending'",
			[input.userId],
		);
		const inserted = await client.query<MfaFactorRow>(
			`INSERT INTO rep_mfa_factors
			 (factor_id,user_id,factor_type,label,secret_ciphertext,status)
			 VALUES ($1,$2,'totp',$3,$4,'pending') RETURNING *`,
			[
				factorId,
				input.userId,
				input.label?.slice(0, 80) ?? null,
				encryptSecret(secret),
			],
		);
		await appendAuthenticationAudit(client, {
			userId: input.userId,
			action: "mfa_enrolled",
			actorRef: input.actorRef,
			payload: { factorId, type: "totp", status: "pending" },
		});
		const label = encodeURIComponent(`${input.issuer}:${input.accountName}`);
		const otpauthUri = `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(input.issuer)}&algorithm=SHA1&digits=6&period=30`;
		return { factor: rowToFactor(inserted.rows[0]), secret, otpauthUri };
	});
}

export async function verifyTotpEnrollment(input: {
	userId: string;
	factorId: string;
	code: string;
	actorRef: string;
}): Promise<{ factor: MfaFactor; recoveryCodes: string[] } | null> {
	const pool = await requirePool();
	return inTransaction(pool, async (client) => {
		const factorResult = await client.query<MfaFactorRow>(
			`SELECT * FROM rep_mfa_factors
			 WHERE factor_id=$1 AND user_id=$2 AND status='pending' FOR UPDATE`,
			[input.factorId, input.userId],
		);
		const factor = factorResult.rows[0];
		if (!factor) return null;
		const step = matchingTotpStep(
			decryptSecret(factor.secret_ciphertext),
			input.code,
		);
		if (step === null) return null;
		const updated = await client.query<MfaFactorRow>(
			`UPDATE rep_mfa_factors
			 SET status='active',verified_at=now(),last_used_step=$3
			 WHERE factor_id=$1 AND user_id=$2 RETURNING *`,
			[input.factorId, input.userId, step],
		);
		const recoveryCodes = generateRecoveryCodes();
		for (const code of recoveryCodes)
			await client.query(
				`INSERT INTO rep_mfa_recovery_codes (factor_id,code_hash)
				 VALUES ($1,$2)`,
				[input.factorId, recoveryCodeHash(code)],
			);
		await appendAuthenticationAudit(client, {
			userId: input.userId,
			action: "mfa_verified",
			actorRef: input.actorRef,
			payload: { factorId: input.factorId, enrollment: true },
		});
		return { factor: rowToFactor(updated.rows[0]), recoveryCodes };
	});
}

export async function verifyMfaChallenge(input: {
	userId: string;
	code: string;
	actorRef: string;
}): Promise<{
	verified: true;
	method: "totp" | "recovery";
	factorId: string;
} | null> {
	const pool = await requirePool();
	return inTransaction(pool, async (client) => {
		const factorResult = await client.query<MfaFactorRow>(
			`SELECT * FROM rep_mfa_factors
			 WHERE user_id=$1 AND status='active' ORDER BY verified_at DESC LIMIT 1
			 FOR UPDATE`,
			[input.userId],
		);
		const factor = factorResult.rows[0];
		if (!factor) return null;
		const normalizedCode = input.code.trim().toUpperCase();
		const recovery = await client.query<{ code_hash: string }>(
			`UPDATE rep_mfa_recovery_codes
			 SET used_at=now()
			 WHERE factor_id=$1 AND code_hash=$2 AND used_at IS NULL
			 RETURNING code_hash`,
			[factor.factor_id, recoveryCodeHash(normalizedCode)],
		);
		if (recovery.rows[0]) {
			await appendAuthenticationAudit(client, {
				userId: input.userId,
				action: "mfa_recovery_used",
				actorRef: input.actorRef,
				payload: { factorId: factor.factor_id },
			});
			return { verified: true, method: "recovery", factorId: factor.factor_id };
		}
		const step = matchingTotpStep(
			decryptSecret(factor.secret_ciphertext),
			normalizedCode,
		);
		if (step === null || step <= Number(factor.last_used_step ?? -1))
			return null;
		await client.query(
			"UPDATE rep_mfa_factors SET last_used_step=$2 WHERE factor_id=$1",
			[factor.factor_id, step],
		);
		await appendAuthenticationAudit(client, {
			userId: input.userId,
			action: "mfa_verified",
			actorRef: input.actorRef,
			payload: { factorId: factor.factor_id, enrollment: false },
		});
		return { verified: true, method: "totp", factorId: factor.factor_id };
	});
}

export async function listMfaFactors(userId: string): Promise<MfaFactor[]> {
	const pool = await requirePool();
	const result = await pool.query<MfaFactorRow>(
		`SELECT * FROM rep_mfa_factors
		 WHERE user_id=$1 ORDER BY created_at DESC`,
		[userId],
	);
	return result.rows.map(rowToFactor);
}

export async function hasActiveMfaFactor(userId: string): Promise<boolean> {
	const pool = await requirePool();
	const result = await pool.query<{ active: boolean }>(
		`SELECT EXISTS(
		 SELECT 1 FROM rep_mfa_factors WHERE user_id=$1 AND status='active'
		) AS active`,
		[userId],
	);
	return Boolean(result.rows[0]?.active);
}

export async function revokeMfaFactor(input: {
	userId: string;
	factorId: string;
	actorRef: string;
	proofCode: string;
}): Promise<boolean> {
	const proof = await verifyMfaChallenge({
		userId: input.userId,
		code: input.proofCode,
		actorRef: input.actorRef,
	});
	if (!proof || proof.factorId !== input.factorId) return false;
	const pool = await requirePool();
	return inTransaction(pool, async (client) => {
		const revoked = await client.query<{ factor_id: string }>(
			`UPDATE rep_mfa_factors
		 SET status='revoked',revoked_at=now()
		 WHERE factor_id=$1 AND user_id=$2 AND status='active'
		 RETURNING factor_id`,
			[input.factorId, input.userId],
		);
		if (!revoked.rows[0]) return false;
		await appendAuthenticationAudit(client, {
			userId: input.userId,
			action: "mfa_revoked",
			actorRef: input.actorRef,
			payload: { factorId: input.factorId },
		});
		return true;
	});
}
