import type { MiddlewareHandler } from "hono";
import type { HonoEnv } from "../types.js";

export function securityHeadersMiddleware(
	devMode: boolean,
	options: {
		/** Extra addresses the chat page may call, beyond this origin. */
		chatConnect?: string[];
		/** Cloudflare Turnstile's script and frame are allowed on the chat page. */
		chatTurnstile?: boolean;
	} = {},
): MiddlewareHandler<HonoEnv> {
	const turnstile = options.chatTurnstile
		? " https://challenges.cloudflare.com"
		: "";
	const chatConnect = ["'self'", ...(options.chatConnect ?? [])].join(" ");
	return async (c, next) => {
		await next();
		c.header("x-content-type-options", "nosniff");
		c.header("x-frame-options", "DENY");
		c.header("referrer-policy", "no-referrer");
		c.header("permissions-policy", "camera=(), microphone=(), geolocation=()");
		c.header("cross-origin-opener-policy", "same-origin");
		c.header("cross-origin-resource-policy", "same-site");
		if (!devMode)
			c.header(
				"strict-transport-security",
				"max-age=31536000; includeSubDomains",
			);

		if (
			c.req.path === "/admin/dashboard" ||
			c.req.path === "/dashboard" ||
			c.req.path.startsWith("/dashboard/")
		) {
			c.header(
				"content-security-policy",
				"default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
			);
		} else if (
			c.req.path.startsWith("/probe/report/") ||
			c.req.path.startsWith("/admin/probe/report/") ||
			c.req.path.startsWith("/trust/")
		) {
			// Self-contained HTML reports — allow inline styles and SVG data URIs, no scripts
			c.header(
				"content-security-policy",
				"default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
			);
		} else if (
			c.req.path.startsWith("/network/overview") ||
			c.req.path.startsWith("/audit")
		) {
			// Dashboard / audit scorecard — inline styles + Google Fonts + form submission
			c.header(
				"content-security-policy",
				"default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
			);
		} else if (c.req.path === "/chat" || c.req.path.startsWith("/chat/")) {
			// Chat page: its own files only. No inline code, nothing from elsewhere.
			c.header(
				"content-security-policy",
				`default-src 'none'; script-src 'self'${turnstile}; style-src 'self'; connect-src ${chatConnect}; img-src 'self' data:; font-src 'self';${turnstile ? ` frame-src${turnstile};` : ""} form-action 'none'; frame-ancestors 'none'; base-uri 'none'`,
			);
		} else if (c.req.path === "/research/oauth/authorize") {
			// The approval page sets its own policy: its form leads back to the
			// app that asked, which form-action must name.
			if (!c.res.headers.get("content-security-policy"))
				c.header(
					"content-security-policy",
					"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
				);
		} else if (c.req.path.startsWith("/console")) {
			// Client console uses server-rendered inline scripts plus same-origin,
			// integrity-bound AVAL modules and a same-origin decoder worker.
			c.header(
				"content-security-policy",
				"default-src 'none'; script-src 'self' 'unsafe-inline'; worker-src 'self'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
			);
		} else {
			c.header(
				"content-security-policy",
				"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
			);
		}
	};
}
