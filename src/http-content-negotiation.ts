/**
 * Content negotiation and JSON Content-Type enforcement for JSON-first API routes.
 */

import type { MiddlewareHandler } from "hono";
import type { HonoEnv } from "./types.js";

const SKIP_ACCEPT = new Set(["/billing/webhook"]);

const SKIP_JSON_CT = new Set([
	"/billing/webhook",
	"/dashboard/session",
	"/audit",
]);

/** OAuth sends forms: the token request and the approval page's answer (RFC 6749). */
const OAUTH_FORMS = new Set([
	"/research/oauth/authorize",
	"/research/oauth/token",
]);

function consoleFormMutation(path: string): boolean {
	return (
		path === "/console/session" ||
		path === "/console/logout" ||
		path === "/console/organizations" ||
		path === "/console/proxy" ||
		path.startsWith("/console/credit/")
	);
}

/** Forwarding routes may use arbitrary upstream Content-Types (SSE, multipart, etc.). */
function proxyPassthroughMutating(path: string, method: string): boolean {
	if (!["POST", "PUT", "PATCH"].includes(method)) return false;
	if (path === "/proxy/register") return false;
	const match = path.match(/^\/proxy\/([^/]+)(\/.*)?$/);
	if (!match) return false;
	const suffix = match[2] || "/";
	if (suffix === "/tokens" || suffix === "/tokens/revoke") return false;
	return true;
}

function responseFamily(path: string): "json" | "html" | "text" | "any" {
	if (path.startsWith("/console/credit/reports/")) return "any";
	if (path === "/console" || path.startsWith("/console/")) return "html";
	if (
		path === "/dashboard/session" ||
		path === "/dashboard/api/summary" ||
		path === "/dashboard/app.js"
	) {
		return "any";
	}
	if (path === "/dashboard") return "html";
	// MCP clients probe with GET for an event stream; the gateway answers 405,
	// which they understand, rather than the 406 a JSON-only route would give.
	if (path === "/research/mcp") return "any";
	if (path === "/research/oauth/authorize") return "html";
	if (path === "/robots.txt") return "text";
	if (path === "/billing/success" || path === "/billing/cancel") return "text";
	if (path === "/billing/webhook") return "any";
	// Chat replies stream as server-sent events; the relay also carries
	// encrypted bodies and Intel's signed collateral.
	if (path === "/chat/v1/chat/completions" || path.startsWith("/chat/e2e/"))
		return "any";
	// Passthrough may return JSON, SSE, HTML, or binary from the origin API.
	if (
		path.startsWith("/proxy/") &&
		path !== "/proxy/register" &&
		path !== "/proxy/clients"
	) {
		return "any";
	}
	return "json";
}

function acceptMatches(
	accept: string,
	family: "json" | "html" | "text",
): boolean {
	const lower = accept.toLowerCase();
	if (lower.includes("*/*")) return true;
	if (family === "json") {
		return (
			lower.includes("application/json") || lower.includes("application/*")
		);
	}
	if (family === "html") {
		return lower.includes("text/html") || lower.includes("text/*");
	}
	return lower.includes("text/plain") || lower.includes("text/*");
}

/** Reject requests whose Accept header rules out our response shape (406). */
export const acceptNegotiationMiddleware: MiddlewareHandler<HonoEnv> = async (
	c,
	next,
) => {
	const path = c.req.path;
	if (SKIP_ACCEPT.has(path)) return next();
	const family = responseFamily(path);
	if (family === "any") return next();
	const accept = c.req.header("accept");
	if (!accept?.trim()) return next();
	if (acceptMatches(accept, family)) return next();
	return c.json(
		{
			error: "Not Acceptable: offered response formats do not match Accept",
			requestId: c.get("requestId"),
		},
		406,
	);
};

/** Require application/json for mutating requests (415 if missing/wrong). */
export const requireJsonContentTypeMiddleware: MiddlewareHandler<
	HonoEnv
> = async (c, next) => {
	const method = c.req.method;
	if (!["POST", "PUT", "PATCH"].includes(method)) return next();
	const path = c.req.path;
	if (
		SKIP_JSON_CT.has(path) ||
		OAUTH_FORMS.has(path) ||
		consoleFormMutation(path) ||
		proxyPassthroughMutating(path, method)
	)
		return next();
	const ct = c.req.header("content-type") ?? "";
	if (!ct.toLowerCase().includes("application/json")) {
		return c.json(
			{
				error: "Content-Type must be application/json",
				requestId: c.get("requestId"),
			},
			415,
		);
	}
	return next();
};
