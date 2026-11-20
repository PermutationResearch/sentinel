import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { ADMIN_API_KEY, DEV_MODE } from "../config.js";
import { logger } from "../logger.js";

export const DASHBOARD_COOKIE = "rp_dash";
export const DASHBOARD_SESSION_TTL_MS = Math.max(
	3_600_000,
	Number(process.env.DASHBOARD_SESSION_TTL_MS ?? 28_800_000),
);

export function dashboardHmacSecret(): Buffer {
	const envSecret = (process.env.DASHBOARD_SESSION_SECRET ?? "").trim();
	if (envSecret) {
		return createHash("sha256")
			.update(`v1:dashboard-session:${envSecret}`)
			.digest();
	}
	if (!DEV_MODE) {
		throw new Error(
			"DASHBOARD_SESSION_SECRET is required in production. " +
				"Set a dedicated secret — never reuse ADMIN_API_KEY for session signing.",
		);
	}
	logger.warn(
		"DASHBOARD_SESSION_SECRET not set — using ADMIN_API_KEY fallback (dev mode only)",
	);
	return createHash("sha256")
		.update(`v1:dashboard-session:${ADMIN_API_KEY}`)
		.digest();
}

export type DashboardSession = {
	expiresAtMs: number;
	userId: string;
};

function sessionSignature(message: string): string {
	return createHmac("sha256", dashboardHmacSecret())
		.update(message)
		.digest("hex");
}

export function signDashboardSession(expMs: number, userId?: string): string {
	if (!userId) {
		const legacyMessage = String(expMs);
		return `${legacyMessage}.${sessionSignature(legacyMessage)}`;
	}
	const encodedUserId = Buffer.from(userId, "utf8").toString("base64url");
	const message = `${expMs}.${encodedUserId}`;
	return `${message}.${sessionSignature(message)}`;
}

export function verifyDashboardSession(token: string | undefined): boolean {
	return readDashboardSession(token) !== null || verifyLegacySession(token);
}

function verifyLegacySession(token: string | undefined): boolean {
	if (!token) return false;
	const dot = token.indexOf(".");
	if (dot === -1) return false;
	const expStr = token.slice(0, dot);
	const sig = token.slice(dot + 1);
	const exp = Number(expStr);
	if (!Number.isFinite(exp) || exp < Date.now()) return false;
	const expected = sessionSignature(String(exp));
	if (sig.length !== expected.length) return false;
	return timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

export function readDashboardSession(
	token: string | undefined,
): DashboardSession | null {
	if (!token) return null;
	const parts = token.split(".");
	if (parts.length !== 3) return null;
	const [expStr, encodedUserId, sig] = parts;
	const expiresAtMs = Number(expStr);
	if (!Number.isFinite(expiresAtMs) || expiresAtMs < Date.now()) return null;
	const message = `${expStr}.${encodedUserId}`;
	const expected = sessionSignature(message);
	if (sig.length !== expected.length) return null;
	if (!timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
	try {
		const userId = Buffer.from(encodedUserId, "base64url").toString("utf8");
		if (!userId || userId.length > 200) return null;
		return { expiresAtMs, userId };
	} catch {
		return null;
	}
}
