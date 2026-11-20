/**
 * Centralised error response builder.
 *
 * Ensures every error response includes a consistent shape:
 *   { error: string, requestId?: string, ...extras }
 *
 * Usage:
 *   return errorResponse(c, 400, "Invalid agentId");
 *   return errorResponse(c, 422, parsed.error.flatten());
 *   return errorResponse(c, 429, "Rate limited", { retryAfterSecs: 60 });
 */

import type { Context } from "hono";
import type { HonoEnv } from "../types.js";

type StatusCode =
	| 400
	| 401
	| 403
	| 404
	| 409
	| 413
	| 422
	| 429
	| 500
	| 502
	| 503;

/**
 * Build a typed JSON error response with automatic requestId injection.
 *
 * @param c       Hono context
 * @param status  HTTP status code
 * @param error   Error message or structured error object (e.g. zod flatten)
 * @param extras  Optional additional fields merged into the response body
 */
export function errorResponse(
	c: Context<HonoEnv>,
	status: StatusCode,
	error: string | Record<string, unknown>,
	extras?: Record<string, unknown>,
) {
	const requestId = c.get("requestId");
	return c.json(
		{
			error,
			...(requestId ? { requestId } : {}),
			...extras,
		},
		status,
	);
}
