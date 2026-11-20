import type { MiddlewareHandler } from "hono";
import { adminClientIpAllowed } from "../admin-access.js";
import { isAdminApiKey } from "../api-key-auth.js";
import { verifyPrivyToken } from "../billing.js";
import { activeCustodyMembership } from "../custody-authority.js";
import { logger } from "../logger.js";
import { PAYG } from "../plans.js";
import { getProxyClientAuthoritative } from "../proxy-store.js";
import { verifyProxyToken } from "../proxy-token-store.js";
import type { HonoEnv } from "../types.js";
import {
	consumeRequestAuthoritative,
	getUserByKeyAuthoritative,
} from "../user-authority.js";
import { getErrorMessage } from "../utils/errors.js";
import { extractClientIp } from "./rate-limiter.js";

// ─── Config ──────────────────────────────────────────────────────────────────

export interface AuthConfig {
	devMode: boolean;
	privyEnabled: boolean;
	baseUrl: string;
	trustProxy: boolean;
}

// ─── Factory ─────────────────────────────────────────────────────────────────

export function createAuthMiddleware(config: AuthConfig) {
	const requireApiKey: MiddlewareHandler<HonoEnv> = async (c, next) => {
		if (isAdminApiKey(c.req.header("x-api-key"))) {
			if (!adminClientIpAllowed(extractClientIp(c, config.trustProxy))) {
				return c.json(
					{ error: "Admin API access denied from this network" },
					403,
				);
			}
			c.set("isAdmin", true);
			return next();
		}

		const bearer = c.req.header("authorization")?.replace(/^Bearer\s+/i, "");
		if (bearer) {
			if (!config.privyEnabled)
				return c.json(
					{ error: "Wallet auth is disabled for this deployment" },
					401,
				);
			try {
				c.set("user", await verifyPrivyToken(bearer));
				c.set("authMethod", "privy");
				return next();
			} catch (e: unknown) {
				logger.warn({ err: getErrorMessage(e) }, "Privy verify failed");
				return c.json({ error: "Invalid Privy token" }, 401);
			}
		}

		const key = c.req.header("x-api-key");
		const user = key ? await getUserByKeyAuthoritative(key) : undefined;
		if (!user)
			return c.json(
				{
					error: "Provide x-api-key or Authorization: Bearer <privy-token>",
				},
				401,
			);

		if (!config.devMode && !user.emailVerified) {
			return c.json(
				{
					error:
						"Email not verified — check your inbox for the verification link",
					hint: 'Resend: POST /auth/resend-verify with {"email":"..."}',
				},
				403,
			);
		}

		c.set("user", user);
		return next();
	};

	const requireProxyAccess: MiddlewareHandler<HonoEnv> = async (c, next) => {
		const routeClientId = c.req.param("clientId") ?? "";

		if (isAdminApiKey(c.req.header("x-api-key"))) {
			if (!adminClientIpAllowed(extractClientIp(c, config.trustProxy))) {
				return c.json(
					{ error: "Admin API access denied from this network" },
					403,
				);
			}
			c.set("isAdmin", true);
			return next();
		}

		const apiKey = c.req.header("x-api-key");
		const user = apiKey ? await getUserByKeyAuthoritative(apiKey) : undefined;
		if (user) {
			if (!config.devMode && !user.emailVerified) {
				return c.json(
					{
						error:
							"Email not verified — proxy requires an active verified account",
						hint: 'Resend: POST /auth/resend-verify with {"email":"..."}',
					},
					403,
				);
			}
			if (routeClientId) {
				const pc = await getProxyClientAuthoritative(routeClientId);
				const devOwned = Boolean(
					config.devMode &&
						pc?.organizationId?.startsWith("dev-") &&
						(pc.registeredBy === user.apiKey ||
							pc.registeredBy === `user:${user.id}`),
				);
				const authorized = devOwned
					? true
					: pc?.organizationId
						? Boolean(
								await activeCustodyMembership(
									`user:${user.id}`,
									pc.organizationId,
								),
							)
						: Boolean(
								config.devMode &&
									pc &&
									(pc.registeredBy === user.apiKey ||
										pc.registeredBy === `user:${user.id}`),
							);
				if (!pc || !authorized) {
					return c.json({ error: "Proxy client not found" }, 404);
				}
			}
			c.set("user", user);
			return next();
		}

		const raw =
			c.req.header("x-proxy-token") ??
			c.req.header("authorization")?.replace(/^Bearer\s+/i, "");
		if (!raw)
			return c.json(
				{
					error:
						"Provide x-api-key (owner) or x-proxy-token (scoped client token)",
				},
				401,
			);

		const clientId = c.req.param("clientId") ?? "";
		const token = await verifyProxyToken(raw, clientId);
		if (!token) return c.json({ error: "Invalid or expired proxy token" }, 401);

		c.set("proxyToken", {
			tokenId: token.tokenId,
			organizationId: token.organizationId,
			ownerUserId: token.ownerUserId,
			ownerPrincipalRef: token.ownerPrincipalRef,
			scopes: token.scopes,
			environment: token.environment,
		});
		return next();
	};

	function consumeOp(op: keyof typeof PAYG): MiddlewareHandler<HonoEnv> {
		return async (c, next) => {
			if (c.get("isAdmin")) return next();
			const user = c.get("user");
			if (!user)
				return c.json({ error: "Authenticated user context missing" }, 401);
			const result = await consumeRequestAuthoritative(user.apiKey, op);
			if (!result.allowed) {
				return c.json(
					{
						error: result.reason,
						paygRate: `$${PAYG[op]} per ${op}`,
						topup: `${config.baseUrl}/billing/checkout/credits`,
						upgrade: `${config.baseUrl}/billing/checkout/subscription`,
					},
					429,
				);
			}
			c.set("quota", result);
			return next();
		};
	}

	return { requireApiKey, requireProxyAccess, consumeOp };
}
