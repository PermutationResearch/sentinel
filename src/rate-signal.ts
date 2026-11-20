/**
 * Real-time rate signal — leading indicator of abuse.
 *
 * Per (clientId, agentId) we maintain two Redis counters:
 *   rate:60s:{clientId}:{agentId}  — rolling 60-second window
 *   rate:15m:{clientId}:{agentId}  — rolling 15-minute window
 *
 * The returned penalty is ephemeral: it is combined with the decayed
 * historical score at request time but never written to rep_events.
 * This keeps the score cache clean while still catching bursts immediately.
 */

import { redisIncr } from "./redis-cache.js";

export interface RateSignalResult {
	penalty: number;
	signals: string[];
	count60s: number;
	count15m: number;
}

export async function computeRateSignal(
	clientId: string,
	agentId: number,
): Promise<RateSignalResult> {
	const key60s = `rate:60s:${clientId}:${agentId}`;
	const key15m = `rate:15m:${clientId}:${agentId}`;

	const [count60s, count15m] = await Promise.all([
		redisIncr(key60s, 60_000),
		redisIncr(key15m, 900_000),
	]);

	const signals: string[] = [];
	let penalty = 0;

	if (count60s > 30) {
		signals.push("burst-60s");
		penalty -= 50;
	} else if (count60s > 10) {
		signals.push("elevated-60s");
		penalty -= 20;
	}

	if (count15m > 150) {
		signals.push("sustained-15m");
		penalty -= 30;
	}

	return { penalty, signals, count60s, count15m };
}
