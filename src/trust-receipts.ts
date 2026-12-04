import {
	createHash,
	createPrivateKey,
	createPublicKey,
	generateKeyPairSync,
	randomUUID,
	sign,
	verify,
} from "node:crypto";
import {
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { getPgPool } from "./pg-storage.js";
import type { InfluenceProvenance } from "./provenance.js";
import { type ReceiptV1, verdictReceiptV1 } from "./receipt-v1.js";

export type ReceiptPayload = {
	version: "v1";
	receipt_id: string;
	decision_id: string;
	issued_at: string;
	tenant_id: string;
	request_id: string;
	trace_id: string;
	agent_ref: string | null;
	decision: "allow" | "observe" | "challenge" | "block";
	reason_codes: string[];
	policy_version: string;
	score_snapshot?: {
		combined_score?: number;
		tier?: string;
	};
	latency_ms: number;
	trust_decision_latency_ms?: number;
	economics?: {
		fee_cents?: number;
		bond_cents?: number;
		escrow_cents?: number;
		settlement_status?: string;
	};
	/** Velocity-tightened injection bar + amplified auto-flag penalty (optional). */
	injection_adaptive?: {
		base_min_confidence_to_block: number;
		effective_min_confidence_to_block: number;
		velocity_factor: number;
		auto_flag_penalty: number;
		blocks_last_7d: number;
		distinct_tenants_24h: number;
	};
	/** Hashed, non-content provenance of untrusted inputs and trusted policies that influenced this decision. */
	influence_provenance?: InfluenceProvenance;
};

export type SignedReceipt = {
	payload: ReceiptPayload;
	envelope: {
		alg: "EdDSA";
		kid: string;
		payload_sha256: string;
		signature: string;
	};
};

const RECEIPT_FILE =
	process.env.TRUST_RECEIPTS_FILE ?? "./data/trust-receipts.json";
const RECEIPT_KID = process.env.TRUST_RECEIPT_KID ?? "sentinel-dev-ed25519";

const devKeys = generateKeyPairSync("ed25519");
const configuredReceiptKey = process.env.TRUST_RECEIPT_PRIVATE_KEY_PEM?.trim();
if (process.env.DEV_MODE !== "true" && !configuredReceiptKey) {
	throw new Error(
		"[trust-receipts] TRUST_RECEIPT_PRIVATE_KEY_PEM is required when DEV_MODE is not true " +
			"(set a stable Ed25519 PEM — ephemeral dev keys must not be used in production)",
	);
}
const privateKeyPem =
	configuredReceiptKey ||
	devKeys.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
const privateKey = createPrivateKey(privateKeyPem);
// The published and verifying key always matches the signing key. A configured
// public key is only a cross-check.
const publicKey = createPublicKey(privateKey);
const publicKeyPem = publicKey
	.export({ format: "pem", type: "spki" })
	.toString();
const configuredPublicKeyPem = process.env.TRUST_RECEIPT_PUBLIC_KEY_PEM?.trim();
if (
	configuredPublicKeyPem &&
	createPublicKey(configuredPublicKeyPem)
		.export({ format: "pem", type: "spki" })
		.toString() !== publicKeyPem
) {
	throw new Error(
		"[trust-receipts] TRUST_RECEIPT_PUBLIC_KEY_PEM does not match TRUST_RECEIPT_PRIVATE_KEY_PEM",
	);
}

let cache: SignedReceipt[] = [];
let lastMtime = 0;

function canonicalize(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
	const entries = Object.entries(value as Record<string, unknown>)
		.filter(([, v]) => v !== undefined)
		.sort(([a], [b]) => a.localeCompare(b));
	return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
}

function refresh(force = false): void {
	const mtime = fileMtimeMs(RECEIPT_FILE);
	if (!force && mtime <= lastMtime) return;
	cache = readJsonFile<SignedReceipt[]>(RECEIPT_FILE, []);
	lastMtime = mtime;
}

async function persist(): Promise<void> {
	await withFileLock(RECEIPT_FILE, () => {
		writeJsonFileAtomic(RECEIPT_FILE, cache);
		lastMtime = fileMtimeMs(RECEIPT_FILE);
	});
}

if (!process.env.DATABASE_URL?.trim()) refresh(true);

export function getReceiptPublicKeys() {
	return {
		keys: [
			{
				kid: RECEIPT_KID,
				alg: "EdDSA",
				publicKeyPem,
			},
		],
	};
}

async function persistReceiptPostgres(receipt: SignedReceipt): Promise<void> {
	const pool = await getPgPool();
	if (!pool)
		throw new Error("PostgreSQL trust-receipt authority is unavailable");
	const client = await pool.connect();
	let began = false;
	try {
		await client.query("BEGIN");
		began = true;
		await client.query(
			`INSERT INTO rep_trust_receipts
			 (receipt_id,tenant_id,decision_id,issued_at,request_id,trace_id,decision,
			  policy_version,payload_sha256,payload,envelope)
			 VALUES ($1,$2,$3,$4::timestamptz,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb)`,
			[
				receipt.payload.receipt_id,
				receipt.payload.tenant_id,
				receipt.payload.decision_id,
				receipt.payload.issued_at,
				receipt.payload.request_id,
				receipt.payload.trace_id,
				receipt.payload.decision,
				receipt.payload.policy_version,
				receipt.envelope.payload_sha256,
				JSON.stringify(receipt.payload),
				JSON.stringify(receipt.envelope),
			],
		);
		// One receipt.v1 chain per tenant; the lock makes seq and prev a
		// single sequence even when verdicts are issued concurrently.
		await client.query(
			"SELECT pg_advisory_xact_lock(hashtext('rep_receipt_chain:' || $1))",
			[receipt.payload.tenant_id],
		);
		const head = await client.query<{ seq: string; hash: string }>(
			"SELECT seq,hash FROM rep_receipt_chain WHERE tenant_id=$1 ORDER BY seq DESC LIMIT 1",
			[receipt.payload.tenant_id],
		);
		const chained = verdictReceiptV1(
			receipt,
			head.rows[0] ? Number(head.rows[0].seq) + 1 : 1,
			head.rows[0]?.hash ?? null,
		);
		await client.query(
			"INSERT INTO rep_receipt_chain (tenant_id,seq,receipt_id,hash,body) VALUES ($1,$2,$3,$4,$5)",
			[
				chained.tenant,
				chained.seq,
				receipt.payload.receipt_id,
				chained.hash,
				JSON.stringify(chained),
			],
		);
		await client.query(
			`INSERT INTO rep_security_outbox
			 (outbox_id,tenant_id,aggregate_type,aggregate_id,topic,payload,idempotency_key)
			 VALUES ($1,$2,'trust_receipt',$3,'security.trust-receipt.issued',$4::jsonb,$5)`,
			[
				randomUUID(),
				receipt.payload.tenant_id,
				receipt.payload.receipt_id,
				JSON.stringify({
					receiptId: receipt.payload.receipt_id,
					decisionId: receipt.payload.decision_id,
					requestId: receipt.payload.request_id,
					payloadSha256: receipt.envelope.payload_sha256,
					issuedAt: receipt.payload.issued_at,
				}),
				`trust-receipt:${receipt.payload.receipt_id}`,
			],
		);
		await client.query("COMMIT");
	} catch (error) {
		if (began) await client.query("ROLLBACK").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

export async function issueSignedReceipt(
	input: Omit<
		ReceiptPayload,
		"receipt_id" | "decision_id" | "issued_at" | "version"
	>,
): Promise<SignedReceipt> {
	const payload: ReceiptPayload = {
		version: "v1",
		receipt_id: `tr_${randomUUID()}`,
		decision_id: `dec_${randomUUID()}`,
		issued_at: new Date().toISOString(),
		...input,
	};
	const canonical = canonicalize(payload);
	const payload_sha256 = createHash("sha256").update(canonical).digest("hex");
	const signature = sign(null, Buffer.from(canonical), privateKey).toString(
		"base64url",
	);
	const receipt: SignedReceipt = {
		payload,
		envelope: {
			alg: "EdDSA",
			kid: RECEIPT_KID,
			payload_sha256,
			signature,
		},
	};
	if (process.env.DATABASE_URL?.trim()) {
		await persistReceiptPostgres(receipt);
	} else {
		cache.unshift(receipt);
		cache = cache.slice(0, 10_000);
		await persist();
	}
	return receipt;
}

/** Parse and narrow admin-supplied receipt JSON before verify. */
export function parseSignedReceiptInput(raw: unknown): SignedReceipt | null {
	if (!raw || typeof raw !== "object") return null;
	const o = raw as Record<string, unknown>;
	const envelope = o.envelope;
	const payload = o.payload;
	if (
		!envelope ||
		typeof envelope !== "object" ||
		!payload ||
		typeof payload !== "object"
	)
		return null;
	const e = envelope as Record<string, unknown>;
	const p = payload as Record<string, unknown>;
	if (
		e.alg !== "EdDSA" ||
		typeof e.kid !== "string" ||
		typeof e.payload_sha256 !== "string" ||
		typeof e.signature !== "string"
	)
		return null;
	if (
		p.version !== "v1" ||
		typeof p.receipt_id !== "string" ||
		typeof p.decision_id !== "string" ||
		typeof p.issued_at !== "string" ||
		typeof p.tenant_id !== "string" ||
		typeof p.request_id !== "string" ||
		typeof p.trace_id !== "string"
	)
		return null;
	if (p.agent_ref !== null && typeof p.agent_ref !== "string") return null;
	if (
		!["allow", "observe", "challenge", "block"].includes(p.decision as string)
	)
		return null;
	if (
		!Array.isArray(p.reason_codes) ||
		!p.reason_codes.every((x) => typeof x === "string")
	)
		return null;
	if (typeof p.policy_version !== "string" || typeof p.latency_ms !== "number")
		return null;
	return raw as SignedReceipt;
}

export function verifySignedReceipt(receipt: SignedReceipt): boolean {
	const canonical = canonicalize(receipt.payload);
	const payloadHash = createHash("sha256").update(canonical).digest("hex");
	if (payloadHash !== receipt.envelope.payload_sha256) return false;
	return verify(
		null,
		Buffer.from(canonical),
		publicKey,
		Buffer.from(receipt.envelope.signature, "base64url"),
	);
}

function receiptFromRow(row: {
	payload: ReceiptPayload;
	envelope: SignedReceipt["envelope"];
}): SignedReceipt {
	return { payload: row.payload, envelope: row.envelope };
}

export async function getReceiptById(
	receiptId: string,
	tenantId?: string,
): Promise<SignedReceipt | undefined> {
	if (process.env.DATABASE_URL?.trim()) {
		const pool = await getPgPool();
		if (!pool)
			throw new Error("PostgreSQL trust-receipt authority is unavailable");
		const result = await pool.query<{
			payload: ReceiptPayload;
			envelope: SignedReceipt["envelope"];
		}>(
			tenantId
				? "SELECT payload,envelope FROM rep_trust_receipts WHERE receipt_id=$1 AND tenant_id=$2"
				: "SELECT payload,envelope FROM rep_trust_receipts WHERE receipt_id=$1",
			tenantId ? [receiptId, tenantId] : [receiptId],
		);
		return result.rows[0] ? receiptFromRow(result.rows[0]) : undefined;
	}
	refresh();
	return cache.find((r) => r.payload.receipt_id === receiptId);
}

export async function listReceipts(limit = 100): Promise<SignedReceipt[]> {
	if (process.env.DATABASE_URL?.trim()) {
		const pool = await getPgPool();
		if (!pool)
			throw new Error("PostgreSQL trust-receipt authority is unavailable");
		const boundedLimit = Math.max(1, Math.min(1_000, Math.trunc(limit)));
		const result = await pool.query<{
			payload: ReceiptPayload;
			envelope: SignedReceipt["envelope"];
		}>(
			"SELECT payload,envelope FROM rep_trust_receipts ORDER BY issued_at DESC LIMIT $1",
			[boundedLimit],
		);
		return result.rows.map(receiptFromRow);
	}
	refresh();
	return cache.slice(0, limit);
}

export async function listReceiptsForTenants(
	tenantIds: string[],
	limit = 100,
): Promise<SignedReceipt[]> {
	const uniqueTenantIds = [...new Set(tenantIds.filter(Boolean))];
	if (uniqueTenantIds.length === 0) return [];
	if (process.env.DATABASE_URL?.trim()) {
		const pool = await getPgPool();
		if (!pool)
			throw new Error("PostgreSQL trust-receipt authority is unavailable");
		const boundedLimit = Math.max(1, Math.min(1_000, Math.trunc(limit)));
		const result = await pool.query<{
			payload: ReceiptPayload;
			envelope: SignedReceipt["envelope"];
		}>(
			`SELECT payload,envelope FROM rep_trust_receipts
			 WHERE tenant_id=ANY($1::text[]) ORDER BY issued_at DESC LIMIT $2`,
			[uniqueTenantIds, boundedLimit],
		);
		return result.rows.map(receiptFromRow);
	}
	refresh();
	return cache
		.filter((receipt) => uniqueTenantIds.includes(receipt.payload.tenant_id))
		.slice(0, limit);
}

/** A tenant's whole receipt.v1 chain, in order. PostgreSQL only. */
export async function listReceiptChain(tenantId: string): Promise<ReceiptV1[]> {
	const pool = await getPgPool();
	if (!pool)
		throw new Error(
			"receipt.v1 chains are kept only in PostgreSQL (DATABASE_URL)",
		);
	const result = await pool.query<{ body: string }>(
		"SELECT body FROM rep_receipt_chain WHERE tenant_id=$1 ORDER BY seq",
		[tenantId],
	);
	return result.rows.map((row) => JSON.parse(row.body) as ReceiptV1);
}
