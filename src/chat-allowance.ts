/**
 * Free chat allowance: a fixed number of prompts per account in a window that
 * opens with the first prompt and closes `windowMs` later.
 *
 * Counters live in the shared cache (Redis when REDIS_URL is set, otherwise
 * this process's memory). Losing the cache resets everyone's allowance; it is
 * a spending guard, not a billing record.
 */

import { redisGet, redisIncrByFloat, redisSetNx } from "./redis-cache.js";

export type ChatAllowance = {
	limit: number;
	used: number;
	remaining: number;
	/** When the current window closes; null while no window is open. */
	resetsAt: string | null;
};

export type ChatGrant = ChatAllowance & {
	allowed: boolean;
	/** Identifies the window a prompt was counted in, for `refund`. */
	windowStart: number;
};

export type ChatAllowanceStore = ReturnType<typeof createChatAllowance>;

export function createChatAllowance(config: {
	/** Prompts per window when `limitFor` is absent or gives nothing usable. */
	limit: number;
	windowMs: number;
	/** The limit for one account, such as from its plan. Read on every call. */
	limitFor?: (userId: string) => Promise<number>;
	/** Names this allowance's counters, so separate allowances count apart. */
	name?: string;
}) {
	const { limit: defaultLimit, windowMs } = config;
	if (!Number.isSafeInteger(defaultLimit) || defaultLimit <= 0)
		throw new Error("Chat allowance limit must be a positive whole number");
	if (!Number.isSafeInteger(windowMs) || windowMs <= 0)
		throw new Error("Chat allowance window must be a positive whole number");

	const name = config.name ?? "freechat";
	const startKey = (userId: string) => `sentinel:${name}:start:${userId}`;
	// The counter is named after its window, so a new window starts from zero
	// even if the old counter outlives the old window by a moment.
	const countKey = (userId: string, start: number) =>
		`sentinel:${name}:count:${userId}:${start}`;

	async function limitOf(userId: string): Promise<number> {
		const limit = config.limitFor
			? await config.limitFor(userId)
			: defaultLimit;
		return Number.isSafeInteger(limit) && limit > 0 ? limit : defaultLimit;
	}

	function allowance(
		used: number,
		start: number | null,
		limit: number,
	): ChatAllowance {
		const counted = Math.min(Math.max(used, 0), limit);
		return {
			limit,
			used: counted,
			remaining: limit - counted,
			resetsAt:
				start === null ? null : new Date(start + windowMs).toISOString(),
		};
	}

	/** The open window's start, opening one now if none is. */
	async function openWindow(userId: string): Promise<number> {
		for (let attempt = 0; attempt < 3; attempt += 1) {
			const now = Date.now();
			if (await redisSetNx(startKey(userId), String(now), windowMs)) return now;
			// Someone else opened it, unless it expired between the two calls.
			const start = await redisGet<number>(startKey(userId));
			if (typeof start === "number") return start;
		}
		throw new Error("Chat allowance window could not be opened");
	}

	return {
		limit: defaultLimit,
		windowMs,

		/** Count one prompt. `allowed` is false once the window's limit is spent. */
		async consume(userId: string): Promise<ChatGrant> {
			const limit = await limitOf(userId);
			const windowStart = await openWindow(userId);
			const key = countKey(userId, windowStart);
			const used = await redisIncrByFloat(key, 1, windowMs);
			if (used > limit) {
				// Keep the counter at the limit so refused calls don't pile up on it.
				await redisIncrByFloat(key, -1, windowMs);
				return {
					...allowance(limit, windowStart, limit),
					allowed: false,
					windowStart,
				};
			}
			return {
				...allowance(used, windowStart, limit),
				allowed: true,
				windowStart,
			};
		},

		/** Give back a prompt that `consume` counted but that was never answered. */
		async refund(userId: string, grant: ChatGrant): Promise<void> {
			if (grant.allowed)
				await redisIncrByFloat(
					countKey(userId, grant.windowStart),
					-1,
					windowMs,
				);
		},

		/** The current allowance, without counting anything. */
		async peek(userId: string): Promise<ChatAllowance> {
			const limit = await limitOf(userId);
			const start = await redisGet<number>(startKey(userId));
			if (typeof start !== "number") return allowance(0, null, limit);
			const used = await redisGet<number>(countKey(userId, start));
			return allowance(typeof used === "number" ? used : 0, start, limit);
		},
	};
}
