import { createHash, timingSafeEqual } from "node:crypto";
import { ADMIN_API_KEY } from "./config.js";

const adminKeyDigest: Buffer | null =
	ADMIN_API_KEY.length > 0
		? createHash("sha256").update(ADMIN_API_KEY, "utf8").digest()
		: null;

/** Constant-time admin API key check (compares SHA-256 digests). */
export function isAdminApiKey(headerValue: string | undefined): boolean {
	if (!headerValue?.trim() || !adminKeyDigest) return false;
	const probe = createHash("sha256")
		.update(headerValue.trim(), "utf8")
		.digest();
	if (probe.length !== adminKeyDigest.length) return false;
	return timingSafeEqual(probe, adminKeyDigest);
}
