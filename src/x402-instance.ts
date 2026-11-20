import {
	type HTTPAdapter,
	HTTPFacilitatorClient,
	x402HTTPResourceServer,
	x402ResourceServer,
} from "@x402/core/server";
import type { Network } from "@x402/core/types";
import { registerExactEvmScheme } from "@x402/evm/exact/server";
import type { Context } from "hono";
import { getAddress, isAddress } from "viem";
import { isAdminApiKey } from "./api-key-auth.js";
import { callerToAgentId } from "./caller-agent-id.js";
import {
	DEV_MODE,
	X402_ENABLED,
	X402_FACILITATOR_URL,
	X402_LEDGER_MODE,
	X402_NETWORK,
	X402_PAY_TO,
	X402_PING_PRICE,
	X402_SETTLE_IDEMPOTENCY_TTL_MS,
	X402_USE_REP_MULTIPLIER,
} from "./config.js";
import { logger } from "./logger.js";
import { redisDel, redisSetNx } from "./redis-cache.js";
import {
	addCreditsAuthoritative,
	consumeRequestAuthoritative,
	getUserByKeyAuthoritative,
} from "./user-authority.js";
import { getErrorMessage } from "./utils/errors.js";
import {
	isX402PaymentRecorded,
	paymentIdempotencyKey,
	recordX402PaymentSettled,
} from "./x402-idempotency.js";
import { settleToUsdCents } from "./x402-ledger.js";

let http402: x402HTTPResourceServer | null = null;
let x402InitError: string | null = null;

// In-flight settlement guard — Redis SETNX with short TTL so concurrent
// settlement requests across instances are serialised.  Falls back to an
// in-process Set when Redis is unavailable so the guard still works
// within a single instance.
const IN_FLIGHT_TTL_MS = 30_000; // 30 s — enough for any settlement to complete
const INFLIGHT_KEY = (ikey: string) => `x402:inflight:${ikey}`;

const memPending = new Set<string>();
setInterval(() => {
	if (memPending.size > 10_000) memPending.clear();
}, 15 * 60_000).unref?.();

async function acquireSettleLock(ikey: string): Promise<boolean> {
	// Try Redis first (cross-instance)
	try {
		const acquired = await redisSetNx(
			INFLIGHT_KEY(ikey),
			"1",
			IN_FLIGHT_TTL_MS,
		);
		if (!acquired) return false;
	} catch {
		// Redis unavailable — fall back to in-process guard
		if (memPending.has(ikey)) return false;
		memPending.add(ikey);
		return true;
	}
	memPending.add(ikey);
	return true;
}

async function releaseSettleLock(ikey: string): Promise<void> {
	memPending.delete(ikey);
	await redisDel(INFLIGHT_KEY(ikey)).catch(() => {});
}

export type RepPriceFn = (
	agentId: number,
) => Promise<{ mult: number; tier: string }>;
let repPriceResolver: RepPriceFn | null = null;

export function setX402RepPriceResolver(fn: RepPriceFn | null): void {
	repPriceResolver = fn;
}

export function getX402HttpServer(): x402HTTPResourceServer | null {
	return http402;
}

export function getX402InitError(): string | null {
	return x402InitError;
}

export function x402PayConfigured(): boolean {
	return X402_ENABLED && isAddress(X402_PAY_TO);
}

function roundPriceUsd(n: number): string {
	return String(Math.round(n * 10_000) / 10_000);
}

export async function initX402PaymentServer(): Promise<void> {
	if (!X402_ENABLED) {
		http402 = null;
		x402InitError = null;
		return;
	}
	if (!isAddress(X402_PAY_TO)) {
		http402 = null;
		x402InitError =
			"X402_PAY_TO must be a valid EVM address when X402_ENABLED=true";
		logger.error({ err: x402InitError }, "x402 configuration error");
		return;
	}
	try {
		const payTo = getAddress(X402_PAY_TO);
		const facilitator = new HTTPFacilitatorClient(
			X402_FACILITATOR_URL ? { url: X402_FACILITATOR_URL } : undefined,
		);
		const core = new x402ResourceServer(facilitator);
		registerExactEvmScheme(core, {});

		const resolver = repPriceResolver;
		const dynamicPrice =
			X402_USE_REP_MULTIPLIER && resolver
				? async (ctx: { adapter: HTTPAdapter }) => {
						const base = Number(X402_PING_PRICE);
						if (!Number.isFinite(base) || base <= 0) return X402_PING_PRICE;

						const apiKey = ctx.adapter.getHeader?.("x-api-key")?.trim();
						if (!apiKey || isAdminApiKey(apiKey)) return roundPriceUsd(base);

						const user = await getUserByKeyAuthoritative(apiKey);
						if (!user) return roundPriceUsd(base);

						if (!DEV_MODE && !user.emailVerified) return roundPriceUsd(base);

						const agentId = callerToAgentId(apiKey);
						const { mult } = await resolver(agentId);
						return roundPriceUsd(base * mult);
					}
				: X402_PING_PRICE;

		http402 = new x402HTTPResourceServer(core, {
			"GET /paid/ping": {
				accepts: {
					scheme: "exact",
					network: X402_NETWORK as Network,
					payTo,
					price: dynamicPrice,
					maxTimeoutSeconds: 600,
				},
				description:
					"x402 demo — paid ping (rep-priced quote uses authenticated x-api-key, not ?agentId=)",
				mimeType: "application/json",
			},
		});

		if (X402_LEDGER_MODE === "consume") {
			http402.onProtectedRequest(async (ctx) => {
				const k = ctx.adapter.getHeader("x-api-key")?.trim();
				if (!k) {
					return {
						abort: true,
						reason: "x-api-key required when X402_LEDGER_MODE=consume",
					};
				}
				return undefined;
			});
		}

		await http402.initialize();
		x402InitError = null;
		logger.info("x402 payment server initialized (GET /paid/ping)");
	} catch (e: unknown) {
		http402 = null;
		x402InitError = getErrorMessage(e);
		logger.error({ err: x402InitError }, "x402 failed to initialize");
	}
}

export function honoToX402Adapter(c: Context): HTTPAdapter {
	const url = c.req.url;
	return {
		getHeader: (name) => c.req.header(name) ?? undefined,
		getMethod: () => c.req.method,
		getPath: () => {
			try {
				return new URL(url).pathname;
			} catch {
				return "/";
			}
		},
		getUrl: () => url,
		getAcceptHeader: () => c.req.header("accept") ?? "",
		getUserAgent: () => c.req.header("user-agent") ?? "",
		getQueryParam: (name) => {
			try {
				const v = new URL(url).searchParams.get(name);
				return v ?? undefined;
			} catch {
				return undefined;
			}
		},
	};
}

function responseFromInstructions(
	status: number,
	headers: Record<string, string>,
	body: unknown,
	isHtml?: boolean,
): Response {
	const h = new Headers(headers);
	if (body === undefined || body === null) {
		return new Response(null, { status, headers: h });
	}
	if (isHtml && typeof body === "string") {
		if (!h.has("Content-Type"))
			h.set("Content-Type", "text/html; charset=utf-8");
		return new Response(body, { status, headers: h });
	}
	if (!h.has("Content-Type"))
		h.set("Content-Type", "application/json; charset=utf-8");
	const text = typeof body === "string" ? body : JSON.stringify(body);
	return new Response(text, { status, headers: h });
}

async function applyLedgerBridge(
	c: Context,
	server: x402HTTPResourceServer,
	paymentRequirements: import("@x402/core/types").PaymentRequirements,
	settle: import("@x402/core/types").SettleResponse,
): Promise<{ ledger?: Record<string, unknown>; ledgerError?: string }> {
	if (X402_LEDGER_MODE === "none") return {};

	const apiKey = c.req.header("x-api-key")?.trim();
	if (!apiKey || isAdminApiKey(apiKey)) {
		if (X402_LEDGER_MODE === "credit") {
			return {
				ledger: {
					note: "no x-api-key — settlement recorded, credits unchanged",
				},
			};
		}
		return {};
	}

	const user = await getUserByKeyAuthoritative(apiKey);
	if (!user) {
		return { ledgerError: "unknown x-api-key" };
	}

	if (X402_LEDGER_MODE === "credit") {
		const decimals =
			server.server.getAssetDecimalsForRequirements(paymentRequirements);
		const cents = settleToUsdCents(settle, paymentRequirements, decimals);
		if (cents !== null && cents > 0) {
			await addCreditsAuthoritative(apiKey, cents);
			return { ledger: { mode: "credit", creditsCentsAdded: cents } };
		}
		return {
			ledger: {
				mode: "credit",
				creditsCentsAdded: 0,
				note: "could not derive amount",
			},
		};
	}

	if (X402_LEDGER_MODE === "consume") {
		let mult = 1;
		let tier = "standard";
		if (X402_USE_REP_MULTIPLIER && repPriceResolver) {
			const agentId = callerToAgentId(apiKey);
			const r = await repPriceResolver(agentId);
			mult = r.mult;
			tier = r.tier;
		}
		const result = await consumeRequestAuthoritative(
			apiKey,
			"read",
			mult,
			tier,
		);
		if (!result.allowed) {
			return { ledgerError: result.reason };
		}
		return {
			ledger: {
				mode: "consume",
				source: result.source,
				units: result.units,
				multiplier: mult,
				repTier: tier,
				remaining: result.remaining,
			},
		};
	}

	return {};
}

/** Paid ping: 402 + PAYMENT-REQUIRED when unpaid; verifies, settles, returns JSON + PAYMENT-RESPONSE on success. */
export async function handlePaidPing(c: Context): Promise<Response> {
	if (!X402_ENABLED) {
		return c.json({ error: "x402 is disabled (set X402_ENABLED=true)" }, 404);
	}
	const server = http402;
	if (!server) {
		return c.json(
			{
				error: "x402 unavailable",
				detail: x402InitError ?? "server not initialized",
			},
			503,
		);
	}

	const adapter = honoToX402Adapter(c);
	let path: string;
	try {
		path = new URL(c.req.url).pathname;
	} catch {
		path = "/paid/ping";
	}
	const method = c.req.method;

	const result = await server.processHTTPRequest({
		adapter,
		path,
		method,
	});

	if (result.type === "payment-error") {
		const { status, headers, body, isHtml } = result.response;
		return responseFromInstructions(status, headers, body, isHtml);
	}

	if (result.type === "no-payment-required") {
		return c.json({ error: "unexpected: this route requires payment" }, 500);
	}

	const ikey = paymentIdempotencyKey(method, path, result.paymentPayload);
	if (await isX402PaymentRecorded(ikey)) {
		return c.json({ ok: true, message: "pong", idempotentReplay: true }, 200);
	}

	const lockAcquired = await acquireSettleLock(ikey);
	if (!lockAcquired) {
		return c.json(
			{ error: "settlement already in progress for this payment" },
			409,
		);
	}

	const transportContext = {
		request: { adapter, path, method },
	};

	try {
		const settle = await server.processSettlement(
			result.paymentPayload,
			result.paymentRequirements,
			result.declaredExtensions,
			transportContext,
		);

		if (!settle.success) {
			const fail = settle as {
				response: {
					status: number;
					headers: Record<string, string>;
					body?: unknown;
				};
			};
			return responseFromInstructions(
				fail.response.status,
				fail.response.headers,
				fail.response.body ?? {},
			);
		}

		const recordedFirst = await recordX402PaymentSettled(
			ikey,
			X402_SETTLE_IDEMPOTENCY_TTL_MS,
		);
		if (!recordedFirst) {
			return c.json(
				{
					ok: true,
					message: "pong",
					idempotentReplay: true,
					note: "settlement recorded elsewhere",
				},
				200,
			);
		}

		const { ledger, ledgerError } = await applyLedgerBridge(
			c,
			server,
			result.paymentRequirements,
			settle,
		);

		const headers: Record<string, string> = { ...settle.headers };
		const body: Record<string, unknown> = {
			ok: true,
			message: "pong",
			settlement: {
				transaction: settle.transaction,
				network: settle.network,
				payer: settle.payer,
				amount: settle.amount,
			},
		};
		if (ledger) body.ledger = ledger;
		if (ledgerError) body.ledgerError = ledgerError;

		return c.json(body, 200, headers);
	} finally {
		await releaseSettleLock(ikey);
	}
}
