/**
 * Bandit state store: in-memory cache backed by Postgres.
 *
 * Deterrence signal
 * ─────────────────
 * Per (clientId, agentId) we maintain two rolling 15-minute windows:
 *   • curWindow — requests in the live window
 *   • prvCount  — count from the window that just expired
 *
 * When a window rolls over we compare rates:
 *   curRate = curCount / elapsed_minutes
 *   prvRate = prvCount / 15
 *   deterred = curRate < prvRate   →  reward = 1 (agent slowed down)
 *   not deterred                   →  reward = 0 (agent absorbed cost)
 *
 * This reward is applied to the arm that was active during the previous
 * window, giving the bandit a clean signal per observation epoch.
 *
 * Postgres flush
 * ──────────────
 * Bandit state mutations are applied in-memory immediately and batched to
 * Postgres every 30 s.  A cold start loads state from Postgres on the first
 * request for each (clientId, tier) and caches it for the process lifetime.
 */

import {
	type BanditState,
	computeArmVariance,
	initialState,
	recordOutcome,
	selectArm,
	type TierKey,
} from "./bandit.js";
import { emitHsmEvent, resolveCompanyId } from "./hsm-ii-client.js";
import { logger } from "./logger.js";
import { getPgPool } from "./pg-storage.js";
import { getErrorMessage } from "./utils/errors.js";

export { tierKeyFromLabel } from "./bandit.js";
export type { BanditState, TierKey };

// ── In-memory bandit state cache ─────────────────────────────────────────────

const MAX_STATE_CACHE_SIZE = 10_000;
const stateCache = new Map<string, BanditState>(); // key: `${clientId}:${tier}`
const dirtyKeys = new Set<string>(); // needs Postgres flush

function evictOldest<V>(map: Map<string, V>, maxSize: number): void {
	if (map.size <= maxSize) return;
	const excess = map.size - maxSize;
	const iter = map.keys();
	for (let i = 0; i < excess; i++) {
		const { value, done } = iter.next();
		if (done) break;
		map.delete(value);
	}
}

function stateCacheKey(clientId: string, domain: string) {
	return `${clientId}:${domain}`;
}

// ── Per-agent frequency tracking ─────────────────────────────────────────────

const WINDOW_MS = 15 * 60 * 1_000; // 15-minute observation windows

interface FreqEntry {
	curCount: number;
	curStart: number; // epoch ms when current window started
	prvCount: number; // count from the previous (complete) window
	lastArmIdx: number; // arm that was active in the previous window (-1 = none)
	lastTier: TierKey;
}

const MAX_FREQ_MAP_SIZE = 50_000;
const freqMap = new Map<string, FreqEntry>(); // key: `${clientId}:${agentId}`

// ── Core public API ───────────────────────────────────────────────────────────

/**
 * Select the best arm for this (clientId, agentId, tier) request.
 *
 * Side-effects (all in-memory, non-blocking):
 *   1. Computes any pending deterrence signal when the observation window rolls.
 *   2. Updates the arm counts/rewards if a new signal is available.
 *   3. Advances the frequency counter for this agent.
 *
 * Returns the multiplier to apply and the arm index (for future reference).
 */
export async function getBanditMultiplier(
	clientId: string,
	agentId: number,
	tier: TierKey,
): Promise<{ multiplier: number; armIdx: number }> {
	const state = await loadState(clientId, tier);
	const fKey = `${clientId}:${agentId}`;
	const now = Date.now();

	let entry = freqMap.get(fKey);

	// ── Window roll-over: compute deterrence signal ───────────────────────────
	if (entry && now - entry.curStart >= WINDOW_MS) {
		const elapsed = Math.max((now - entry.curStart) / 60_000, 1); // minutes
		const curRate = entry.curCount / elapsed;
		const prvRate = entry.prvCount / 15; // previous window was always 15 min

		if (entry.lastArmIdx >= 0 && entry.prvCount > 1) {
			const deterred = curRate < prvRate;
			const updated = recordOutcome(state, entry.lastArmIdx, deterred ? 1 : 0);
			const cKey = stateCacheKey(clientId, tier);
			stateCache.set(cKey, updated);
			evictOldest(stateCache, MAX_STATE_CACHE_SIZE);
			dirtyKeys.add(cKey);

			// Emit bandit convergence signal to HSM-II once we have enough data.
			// Threshold: ≥30 pulls so trimmed-mean estimates are stable, variance
			// ≥0.08 indicates arms are diverging rather than converging.
			const OSCILLATION_MIN_PULLS = 30;
			const OSCILLATION_VARIANCE_THRESHOLD = 0.08;
			if (updated.totalPulls >= OSCILLATION_MIN_PULLS) {
				const armVariance = computeArmVariance(updated);
				const oscillating = armVariance >= OSCILLATION_VARIANCE_THRESHOLD;
				emitHsmEvent({
					event_type: "bandit_status",
					company_id: resolveCompanyId(clientId),
					oscillating,
					arm_variance: armVariance,
				});
			}
		}

		// Roll window
		entry = {
			curCount: 1,
			curStart: now,
			prvCount: entry.curCount,
			lastArmIdx: entry.lastArmIdx,
			lastTier: tier,
		};
	} else if (!entry) {
		entry = {
			curCount: 1,
			curStart: now,
			prvCount: 0,
			lastArmIdx: -1,
			lastTier: tier,
		};
	} else {
		entry.curCount++;
	}

	// ── Select arm for this request ───────────────────────────────────────────
	const armIdx = selectArm(state);
	entry.lastArmIdx = armIdx;
	entry.lastTier = tier;
	freqMap.set(fKey, entry);
	evictOldest(freqMap, MAX_FREQ_MAP_SIZE);

	return { multiplier: state.arms[armIdx].multiplier, armIdx };
}

/** Return all cached bandit states (admin/observability). */
export function allBanditStates(): BanditState[] {
	return [...stateCache.values()];
}

/** Return bandit states for a specific tenant. */
export function tenantBanditStates(clientId: string): BanditState[] {
	return [...stateCache.values()].filter((s) => s.clientId === clientId);
}

// ── Postgres load ─────────────────────────────────────────────────────────────

/**
 * Load bandit state for an arbitrary domain key (stored in the `tier` column
 * of rep_bandit_state).  `make` builds the untrained default state on a cache
 * and Postgres miss.  Used by both the surcharge bandit (domain = TierKey)
 * and the credit bandits (domain = "credit-repw:<riskTier>" etc.).
 */
export async function loadDomainState(
	clientId: string,
	domain: string,
	make: () => BanditState,
): Promise<BanditState> {
	const key = stateCacheKey(clientId, domain);
	const cached = stateCache.get(key);
	if (cached) return cached;

	const pool = await getPgPool();
	if (pool) {
		try {
			const { rows } = await pool.query<{ state: BanditState }>(
				"SELECT state FROM rep_bandit_state WHERE client_id=$1 AND tier=$2",
				[clientId, domain],
			);
			if (rows[0]) {
				stateCache.set(key, rows[0].state);
				evictOldest(stateCache, MAX_STATE_CACHE_SIZE);
				return rows[0].state;
			}
		} catch {
			/* fall through — use defaults */
		}
	}

	const fresh = make();
	stateCache.set(key, fresh);
	evictOldest(stateCache, MAX_STATE_CACHE_SIZE);
	return fresh;
}

/** Apply an updated state to the cache and queue it for the Postgres flush. */
export function commitDomainState(state: BanditState): void {
	const key = stateCacheKey(state.clientId, state.tier);
	stateCache.set(key, state);
	evictOldest(stateCache, MAX_STATE_CACHE_SIZE);
	dirtyKeys.add(key);
}

async function loadState(
	clientId: string,
	tier: TierKey,
): Promise<BanditState> {
	return loadDomainState(clientId, tier, () => initialState(clientId, tier));
}

// ── Postgres flush (every 30 s) ───────────────────────────────────────────────

async function flushDirty(): Promise<void> {
	if (dirtyKeys.size === 0) return;
	const pool = await getPgPool();
	if (!pool) {
		if (!process.env.DATABASE_URL) dirtyKeys.clear();
		return;
	}

	const keys = [...dirtyKeys];
	dirtyKeys.clear();

	for (const key of keys) {
		const state = stateCache.get(key);
		if (!state) continue;
		try {
			await pool.query(
				`
        INSERT INTO rep_bandit_state (client_id, tier, state, updated_at)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (client_id, tier) DO UPDATE
          SET state = EXCLUDED.state, updated_at = EXCLUDED.updated_at
      `,
				[state.clientId, state.tier, JSON.stringify(state), state.updatedAt],
			);
		} catch (e: unknown) {
			logger.warn({ err: getErrorMessage(e), key }, "Bandit flush error");
			dirtyKeys.add(key); // re-queue on failure
		}
	}
}

let flushTimer: NodeJS.Timeout | null = null;

export function startBanditFlushScheduler(): void {
	if (flushTimer) return;
	flushTimer = setInterval(() => flushDirty().catch(() => {}), 30_000);
	flushTimer.unref();
}

export function stopBanditFlushScheduler(): void {
	if (!flushTimer) return;
	clearInterval(flushTimer);
	flushTimer = null;
}
