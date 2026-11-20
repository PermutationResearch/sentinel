/**
 * Admin operation audit logging middleware.
 *
 * SOC 2 CC6.1 / CC7.2 — logs every admin-authenticated request with:
 *   - Timestamp, request ID, source IP
 *   - HTTP method + path (the operation)
 *   - Response status code
 *   - Duration
 *
 * Writes to the structured logger (stdout JSON) and optionally appends
 * to the hash-chained compliance audit log for tamper-evident retention.
 *
 * Non-admin requests pass through with zero overhead.
 */

import type { Context, Next } from "hono";
import { appendComplianceAuditEvent } from "../compliance.js";
import { logger } from "../logger.js";
import type { HonoEnv } from "../types.js";

/** Paths that are read-only / high-frequency and don't need audit log entries */
const SKIP_AUDIT_LOG = new Set([
	"/admin/metrics",
	"/admin/slo",
	"/admin/events",
	"/health",
]);

/** Whether to also persist admin ops to the hash-chained compliance audit log */
const PERSIST_TO_AUDIT_LOG = process.env.ADMIN_AUDIT_PERSIST !== "false";

export function adminAuditMiddleware() {
	return async (c: Context<HonoEnv>, next: Next) => {
		const t0 = Date.now();
		await next();

		// Only log admin-authenticated requests
		if (!c.get("isAdmin")) return;

		const method = c.req.method;
		const path = c.req.path;
		const status = c.res.status;
		const durationMs = Date.now() - t0;
		const requestId = c.get("requestId") ?? "unknown";

		// Extract source IP (best effort)
		let sourceIp = "unknown";
		try {
			sourceIp =
				c.req.header("cf-connecting-ip") ??
				c.req.header("x-forwarded-for")?.split(",")[0]?.trim() ??
				"unknown";
		} catch {
			// non-critical
		}

		// Always log to structured logger
		logger.info(
			{
				audit: "admin-operation",
				method,
				path,
				status,
				durationMs,
				requestId,
				sourceIp,
			},
			`Admin operation: ${method} ${path} → ${status}`,
		);

		// Skip high-frequency read-only paths from compliance audit log
		if (SKIP_AUDIT_LOG.has(path)) return;

		// Persist mutating operations to hash-chained audit log
		if (PERSIST_TO_AUDIT_LOG && method !== "GET" && method !== "HEAD") {
			appendComplianceAuditEvent({
				type: "policy-update",
				actor: `admin:${sourceIp}`,
				summary: `Admin ${method} ${path} → HTTP ${status}`,
				details: {
					method,
					path,
					status,
					durationMs,
					requestId,
					sourceIp,
				},
			}).catch((err) => {
				logger.warn({ err }, "Failed to persist admin audit event");
			});
		}
	};
}
