import { createHash } from "node:crypto";
import { redisGet, redisSetNx } from "./redis-cache.js";

const MEM = new Map<string, number>();
const MEM_TTL_MS = 60 * 60 * 1000;
const PRUNE_EVERY_MS = 5 * 60 * 1000;
let lastMemPrune = 0;

function pruneMem(): void {
	const now = Date.now();
	if (now - lastMemPrune < PRUNE_EVERY_MS) return;
	lastMemPrune = now;
	for (const [k, t] of MEM) {
		if (now - t > MEM_TTL_MS) MEM.delete(k);
	}
}

/** Canonical idempotency material: method, path, and stable JSON of payment payload. */
export function paymentIdempotencyKey(
	method: string,
	path: string,
	paymentPayload: unknown,
): string {
	const payloadCanon =
		typeof paymentPayload === "string"
			? paymentPayload
			: stableStringify(paymentPayload);
	return createHash("sha256")
		.update(`${method}\n${path}\n${payloadCanon}`, "utf8")
		.digest("hex");
}

function stableStringify(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
	const o = value as Record<string, unknown>;
	const keys = Object.keys(o).sort();
	return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(o[k])}`).join(",")}}`;
}

export async function isX402PaymentRecorded(key: string): Promise<boolean> {
	const r = await redisGet<string>(`x402:settled:${key}`);
	if (r !== null) return true;
	pruneMem();
	return MEM.has(key);
}

/** Returns true if this is the first time we record this payment (set NX). */
export async function recordX402PaymentSettled(
	key: string,
	ttlMs: number,
): Promise<boolean> {
	const nx = await redisSetNx(`x402:settled:${key}`, "1", ttlMs);
	if (!nx) return false;
	pruneMem();
	MEM.set(key, Date.now());
	return true;
}
