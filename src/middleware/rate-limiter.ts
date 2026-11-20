import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { getConnInfo } from "@hono/node-server/conninfo";
import type { Context, MiddlewareHandler } from "hono";
import { logger } from "../logger.js";
import { redisIncr } from "../redis-cache.js";
import type { HonoEnv } from "../types.js";
import { getErrorMessage } from "../utils/errors.js";

// ─── IP helpers ──────────────────────────────────────────────────────────────

export function normalizeIp(raw: string | undefined): string | null {
	if (!raw) return null;
	const value = raw.trim().replace(/^\[|\]$/g, "");
	if (!value) return null;
	if (value.includes(":") && value.includes(".")) {
		const v4 = value.split(":").at(-1);
		if (v4 && isIP(v4) === 4) return v4;
	}
	return isIP(value) ? value : null;
}

export function extractClientIp(
	c: Context<HonoEnv>,
	trustProxy = false,
): string {
	if (trustProxy) {
		const cfIp = normalizeIp(c.req.header("cf-connecting-ip"));
		if (cfIp) return cfIp;
		const xff = c.req.header("x-forwarded-for");
		if (xff) {
			for (const part of xff.split(",")) {
				const ip = normalizeIp(part);
				if (ip) return ip;
			}
		}
		const xr = normalizeIp(c.req.header("x-real-ip"));
		if (xr) return xr;
	}

	try {
		const addr = getConnInfo(c as Context).remote.address;
		const ip = normalizeIp(addr);
		if (ip) return ip;
	} catch {
		/* non-Node runtime / tests */
	}
	return "unknown";
}

// ─── Rate-limit key helpers ──────────────────────────────────────────────────

export function principalForRateLimit(c: Context<HonoEnv>): string | null {
	const proxyToken =
		c.req.header("x-proxy-token") ??
		c.req.header("authorization")?.replace(/^Bearer\s+/i, "");
	const apiKey = c.req.header("x-api-key");
	const digest = (s: string) => createHash("sha256").update(s).digest("hex");
	if (proxyToken) return `proxy:${digest(proxyToken)}`;
	if (apiKey) return `key:${digest(apiKey)}`;
	return null;
}

function globalRateLimitPath(pathname: string): string {
	if (pathname.startsWith("/proxy/")) {
		const rest = pathname.slice("/proxy/".length);
		const id = rest.split("/")[0];
		return id ? `/proxy/${id}` : "/proxy";
	}
	if (pathname.startsWith("/admin/")) return "/admin";
	if (pathname.startsWith("/auth/")) return "/auth";
	if (pathname.startsWith("/agents/")) return "/agents";
	if (pathname.startsWith("/billing/")) return "/billing";
	if (pathname.startsWith("/dashboard")) return "/dashboard";
	const parts = pathname.split("/").filter(Boolean);
	return parts.length ? `/${parts.slice(0, 2).join("/")}` : "/";
}

function endpointRateLimit(
	path: string,
	ipMax: number,
	authMax: number,
): { ipMax: number; authMax: number } {
	if (path.startsWith("/proxy/")) {
		return {
			ipMax: Math.max(20, Math.floor(ipMax * 0.6)),
			authMax: Math.max(120, Math.floor(authMax * 0.7)),
		};
	}
	if (path.startsWith("/admin/")) {
		return {
			ipMax: Math.max(15, Math.floor(ipMax * 0.5)),
			authMax: Math.max(80, Math.floor(authMax * 0.4)),
		};
	}
	if (path.startsWith("/auth/")) {
		return {
			ipMax: Math.max(15, Math.floor(ipMax * 0.7)),
			authMax: Math.max(60, Math.floor(authMax * 0.5)),
		};
	}
	return { ipMax, authMax };
}

function requiresSharedRateLimitStore(path: string): boolean {
	return (
		path === "/audit" ||
		path === "/probe" ||
		path === "/admin/probe" ||
		path.startsWith("/probe/verification-token")
	);
}

// ─── Middleware factory ──────────────────────────────────────────────────────

export interface RateLimiterConfig {
	devMode: boolean;
	trustProxy: boolean;
	windowMs: number;
	ipMax: number;
	authMax: number;
	requireSharedStore?: boolean;
}

export function rateLimiterMiddleware(
	config: RateLimiterConfig,
): MiddlewareHandler<HonoEnv> {
	return async (c, next) => {
		if (config.devMode || c.req.path === "/health") return next();
		if (
			config.requireSharedStore &&
			!process.env.REDIS_URL &&
			requiresSharedRateLimitStore(c.req.path)
		) {
			logger.error(
				{ path: c.req.path },
				"Shared rate limiter unavailable for high-risk route",
			);
			return c.json(
				{
					error:
						"Shared rate limiting unavailable — configure REDIS_URL before using this route",
					requestId: c.get("requestId"),
				},
				503,
			);
		}

		const ip = extractClientIp(c, config.trustProxy);
		const principal = principalForRateLimit(c);
		const pathBucket = globalRateLimitPath(c.req.path);
		const limits = endpointRateLimit(pathBucket, config.ipMax, config.authMax);

		try {
			const ipKey = `glrl:ip:${c.req.method}:${pathBucket}:${ip}`;
			const ipCount = await redisIncr(ipKey, config.windowMs);
			if (ipCount > limits.ipMax) {
				return c.json(
					{
						error: "Rate limit exceeded for source IP",
						retryAfterSecs: Math.ceil(config.windowMs / 1000),
						requestId: c.get("requestId"),
					},
					429,
				);
			}

			if (principal) {
				const pKey = `glrl:principal:${c.req.method}:${pathBucket}:${principal}`;
				const pCount = await redisIncr(pKey, config.windowMs);
				if (pCount > limits.authMax) {
					return c.json(
						{
							error: "Rate limit exceeded for caller identity",
							retryAfterSecs: Math.ceil(config.windowMs / 1000),
							requestId: c.get("requestId"),
						},
						429,
					);
				}
			}
		} catch (e: unknown) {
			logger.error({ err: getErrorMessage(e) }, "Rate limit check failed");
			return c.json(
				{
					error: "Rate limiting unavailable — try again shortly",
					requestId: c.get("requestId"),
				},
				503,
			);
		}

		return next();
	};
}
