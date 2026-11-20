// ─── MPP (mpp.dev) payment server ─────────────────────────────────────────────
// Implements the MPP server quickstart (https://mpp.dev/quickstart/server)
// using the official `mppx/hono` middleware on the Tempo USDC rail.
//
// Mirrors the dormant x402 pattern: lazily initialised, init errors captured
// for the /status surface, and the charge middleware returns 503 (never throws)
// when the payment server failed to come up.

import type { Context, MiddlewareHandler, Next } from "hono";
import { Mppx, tempo } from "mppx/hono";
import { privateKeyToAccount } from "viem/accounts";
import {
	MPP_PAY_TO,
	MPP_PRICE,
	MPP_PRIVATE_KEY,
	MPP_SECRET_KEY,
	MPP_TEMPO_CURRENCY,
} from "./config.js";
import { logger } from "./logger.js";
import { getErrorMessage } from "./utils/errors.js";

// Factory so the concrete Mppx generic params (methods/http) are inferred
// rather than collapsing to the empty defaults of `ReturnType<typeof create>`.
function createMpp() {
	const account = privateKeyToAccount(MPP_PRIVATE_KEY as `0x${string}`);
	return Mppx.create({
		secretKey: MPP_SECRET_KEY,
		methods: [
			tempo({
				account,
				currency: MPP_TEMPO_CURRENCY as `0x${string}`,
				recipient: MPP_PAY_TO as `0x${string}`,
			}),
		],
	});
}

let mppx: ReturnType<typeof createMpp> | null = null;
let mppInitError: string | null = null;
const chargeHandlers = new Map<string, MiddlewareHandler>();

/** Initialise the MPP payment server once. Safe to call repeatedly. */
export function initMppPaymentServer(): void {
	if (mppx || mppInitError) return;
	try {
		mppx = createMpp();
		logger.info(
			{ recipient: MPP_PAY_TO, currency: MPP_TEMPO_CURRENCY, price: MPP_PRICE },
			"MPP payment server initialised",
		);
	} catch (err) {
		mppInitError = getErrorMessage(err);
		logger.error({ err: mppInitError }, "MPP payment server init failed");
	}
}

export function mppConfigured(): boolean {
	return mppx !== null;
}

export function getMppInitError(): string | null {
	return mppInitError;
}

/**
 * Hono middleware that charges `amount` (default MPP_PRICE) for the wrapped
 * route via the MPP 402 challenge/credential flow. Returns 503 instead of
 * throwing when the payment server is unavailable.
 */
export function mppCharge(amount: string = MPP_PRICE): MiddlewareHandler {
	return async (c: Context, next: Next) => {
		if (!mppx) {
			return c.json(
				{
					error: "MPP payment server not initialised",
					detail: mppInitError ?? "call initMppPaymentServer() at startup",
				},
				503,
			);
		}
		let handler = chargeHandlers.get(amount);
		if (!handler) {
			handler = mppx.charge({ amount }) as MiddlewareHandler;
			chargeHandlers.set(amount, handler);
		}
		return handler(c, next);
	};
}
