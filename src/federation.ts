/**
 * federation.ts — Cross-tenant trust sharing protocol.
 *
 * The reputation network's moat is cross-tenant data: when Agent X gets
 * blocked by 5 different API providers, every provider in the network
 * benefits from that signal — even if they've never seen Agent X before.
 *
 * No single provider can replicate this. That's the flywheel.
 *
 * Protocol overview
 * ─────────────────
 * 1. **Contribution**: Tenants opt-in to share anonymised block/threat signals.
 *    Raw request data never leaves the tenant boundary — only structured events:
 *    (rotating actor reference, signal type, severity, timestamp).
 *
 * 2. **Aggregation**: Signals are rolled up into a network-wide reputation
 *    overlay. An actor's "network score" combines local reputation with
 *    cross-tenant evidence (weighted by contributor diversity).
 *
 * 3. **Consumption**: Tenants on Platform/Enterprise tiers receive the
 *    aggregated feed — pre-emptive threat intelligence derived from the
 *    entire network, not just their own traffic.
 *
 * Economic story: "Stop paying for bad AI traffic."
 * Every bad request costs compute, bandwidth, and upstream API spend.
 * The federation lets you block known-bad actors before they hit your
 * API — based on what the network has already learned.
 *
 * Privacy guarantees
 * ──────────────────
 * - No PII crosses tenant boundaries
 * - Raw actor, tenant, and entity identifiers never enter signal storage
 * - Actor and contributor references are keyed and rotate with the retention epoch
 * - Contributor references are never returned by public/feed APIs
 * - Tenants can withdraw from the federation at any time; their contributed
 *   signals are purged within 24h
 *
 * Storage: Redis sorted sets for real-time signals, Postgres for durable
 * federation membership and audit trail.
 */

import { randomUUID } from "node:crypto";
import { logger } from "./logger.js";
import { getPgPool } from "./pg-storage.js";
import {
	type FederationActorReference,
	type FederationContributorReference,
	type FederationEntityReference,
	federationActorReference,
	federationActorReferenceSet,
	federationContributorReference,
	federationContributorReferenceSet,
	federationEntityReference,
	isFederationActorReference,
} from "./privacy/federation-reference.js";
import {
	redisDel,
	redisGet,
	redisIncr,
	redisPexpire,
	redisSet,
	redisZadd,
	redisZrangebyscore,
	redisZrem,
} from "./redis-cache.js";
import { getErrorMessage } from "./utils/errors.js";

// ─── Types ───────────────────────────────────────────────────────────────────

export type FederationSignalType =
	| "block-injection" // Prompt injection blocked
	| "block-reputation" // Reputation score below threshold
	| "block-output-scan" // Output scanner caught exfiltration
	| "block-threat-intel" // Known IOC matched
	| "block-rate-limit" // Velocity-based block
	| "flag-behavioral" // Behavioral anomaly flagged
	| "flag-entity" // Entity (domain/IP/package) flagged
	| "trap-confirmed"; // Honeypot/trap confirmed malicious actor

export type FederationSignal = {
	id: string;
	/** Rotating, keyed network reference. Raw actor IDs never enter federation storage. */
	actorRef: FederationActorReference;
	signalType: FederationSignalType;
	severity: "critical" | "high" | "medium" | "low";
	/** Rotating keyed reference used only for diversity aggregation. */
	contributorRef: FederationContributorReference;
	/** Epoch ms when the signal was observed */
	observedAt: number;
	/** Optional keyed, rotating entity reference. */
	entityRef?: FederationEntityReference;
	/** Optional: threat category tag */
	threatTag?: string;
};

export type PublicFederationSignal = Omit<FederationSignal, "contributorRef">;

export function redactFederationSignal(
	signal: FederationSignal,
): PublicFederationSignal {
	const { contributorRef, ...publicSignal } = signal;
	void contributorRef;
	return publicSignal;
}

export type FederationMembership = {
	clientId: string;
	joinedAt: string;
	tier: "contributor" | "consumer" | "full"; // contribute-only, consume-only, or both
	dataShareConsent: boolean;
	/** Number of signals contributed (lifetime) */
	contributionCount: number;
	/** Number of signals consumed (lifetime) */
	consumptionCount: number;
	/** Last signal contributed */
	lastContributedAt: string | null;
	active: boolean;
};
type CachedFederationMembership = Omit<FederationMembership, "clientId">;

function membershipCacheKey(clientId: string): string {
	return `${MEMBER_KEY_PREFIX}${federationContributorReference(clientId)}`;
}

function cacheableMembership(
	membership: FederationMembership,
): CachedFederationMembership {
	const { clientId, ...cached } = membership;
	void clientId;
	return cached;
}

export type NetworkReputation = {
	actorId: number;
	/** Network-wide score: weighted combination of cross-tenant signals */
	networkScore: number;
	/** Number of distinct tenants that flagged this actor (24h window) */
	distinctContributors24h: number;
	/** Total signals across all tenants (7d window) */
	totalSignals7d: number;
	/** Highest severity signal observed */
	maxSeverity: "critical" | "high" | "medium" | "low" | "none";
	/** Signal type breakdown */
	signalBreakdown: Partial<Record<FederationSignalType, number>>;
	/** When this actor was first seen by the network */
	firstSeenAt: string | null;
	/** Most recent signal */
	lastSignalAt: string | null;
};

export type FederationStats = {
	totalMembers: number;
	activeContributors: number;
	signalsLast24h: number;
	signalsLast7d: number;
	uniqueActorsFlagged7d: number;
	/** Distinct actors flagged by the network in the last 7 days (marketing metric). */
	actorsPreBlockedThisWeek: number;
	topSignalTypes: Array<{ type: FederationSignalType; count: number }>;
	networkHealthScore: number; // 0–100: higher = more active/healthy network
};

// ─── Constants ───────────────────────────────────────────────────────────────

const SIGNAL_KEY_PREFIX = "fed:v2:sig:";
const MEMBER_KEY_PREFIX = "fed:v2:member:";
const STATS_KEY = "fed:v2:stats";
const SIGNAL_TTL_MS = 8 * 24 * 60 * 60 * 1000; // 8 days (7d read window + 1d buffer)
const STATS_TTL_MS = 60_000; // 1 minute cache for aggregate stats
const MEMBERSHIP_TTL_MS = 24 * 60 * 60 * 1000; // 24h cache, backed by Postgres

// Severity weights for network score computation
const SEVERITY_WEIGHT: Record<string, number> = {
	critical: 4.0,
	high: 2.5,
	medium: 1.5,
	low: 0.5,
};

// Signal type weights — some signals are stronger evidence than others
const SIGNAL_TYPE_WEIGHT: Partial<Record<FederationSignalType, number>> = {
	"trap-confirmed": 5.0,
	"block-threat-intel": 3.0,
	"block-output-scan": 2.5,
	"block-injection": 2.0,
	"block-reputation": 1.5,
	"flag-behavioral": 1.0,
	"block-rate-limit": 0.8,
	"flag-entity": 0.7,
};

// ─── Rotating keyed contributor references ──────────────────────────────────

/** @deprecated Use federationContributorReference; retained for SDK compatibility. */
export function hashContributor(clientId: string, at = Date.now()): string {
	return federationContributorReference(clientId, at);
}

const FEDERATED_THREAT_CATEGORIES = new Set([
	"behavioral",
	"content-policy",
	"content-policy-escalate",
	"content-policy-rewrite",
	"crawler-bot",
	"exfiltration",
	"fingerprint-match",
	"injection",
	"intent",
	"session-accumulation",
	"threat-intel",
]);

function minimalThreatCategory(value?: string): string | undefined {
	if (!value) return undefined;
	const category = value.trim().toLowerCase().split(":", 1)[0];
	return FEDERATED_THREAT_CATEGORIES.has(category) ? category : "other";
}

// ─── Signal contribution ─────────────────────────────────────────────────────

/**
 * Contribute a trust signal to the federation.
 *
 * Called internally when a tenant's proxy blocks or flags a request.
 * The signal is pseudonymised with rotating keyed actor/contributor references
 * and stored in a Redis sorted set keyed by the temporary actor reference.
 */
export async function contributeSignal(
	clientId: string,
	actorId: number,
	signalType: FederationSignalType,
	severity: FederationSignal["severity"],
	opts?: { entityRef?: string; threatTag?: string },
): Promise<FederationSignal> {
	const membership = await getFederationMembership(clientId);
	if (
		!membership?.active ||
		!membership.dataShareConsent ||
		membership.tier === "consumer"
	)
		throw new Error("Active federation contribution consent is required");
	const observedAt = Date.now();
	const signal: FederationSignal = {
		id: randomUUID(),
		actorRef: federationActorReference(actorId, observedAt),
		signalType,
		severity,
		contributorRef: federationContributorReference(clientId, observedAt),
		observedAt,
		entityRef: opts?.entityRef
			? federationEntityReference(opts.entityRef, observedAt)
			: undefined,
		threatTag: minimalThreatCategory(opts?.threatTag),
	};

	const key = `${SIGNAL_KEY_PREFIX}${signal.actorRef}`;

	try {
		await redisZadd(key, signal.observedAt, JSON.stringify(signal));
		await redisPexpire(key, SIGNAL_TTL_MS);
		const contributionIndexKey = `fed:v2:contrib-index:${signal.contributorRef}`;
		await redisZadd(
			contributionIndexKey,
			signal.observedAt,
			JSON.stringify({ actorKey: key, signal: JSON.stringify(signal) }),
		);
		await redisPexpire(contributionIndexKey, SIGNAL_TTL_MS);

		// Increment contributor stats
		await redisIncr(
			`fed:v2:contrib:${signal.contributorRef}:count`,
			SIGNAL_TTL_MS,
		).catch(() => {});

		// Persist to Postgres for durable audit trail
		await persistSignalToPg(signal).catch((e) => {
			logger.warn(
				{ err: getErrorMessage(e) },
				"Federation signal Postgres persist failed",
			);
		});

		logger.debug(
			{ actorRef: signal.actorRef, signalType, severity, federation: true },
			"Federation signal contributed",
		);
	} catch (e) {
		// Non-fatal — federation is an enrichment layer, not a critical path
		logger.warn(
			{ err: getErrorMessage(e), actorRef: signal.actorRef },
			"Federation signal contribution failed",
		);
	}

	return signal;
}

// ─── Signal consumption / network reputation ─────────────────────────────────

/**
 * Compute the network-wide reputation for an actor.
 *
 * Aggregates all cross-tenant signals from the last 7 days, weighted by:
 *   - Signal severity (critical > high > medium > low)
 *   - Signal type (trap-confirmed >> behavioral flag)
 *   - Contributor diversity (signals from 5 tenants > 5 signals from 1 tenant)
 *
 * Returns a NetworkReputation object that can be merged with the local
 * tenant-specific reputation for a combined trust decision.
 */
export async function getNetworkReputation(
	actorId: number,
): Promise<NetworkReputation> {
	const now = Date.now();
	const sevenDaysAgo = now - 7 * 24 * 60 * 60 * 1000;
	const oneDayAgo = now - 24 * 60 * 60 * 1000;
	const actorRefs = federationActorReferenceSet(actorId, sevenDaysAgo, now);

	let rawSignals: string[];
	try {
		rawSignals = (
			await Promise.all(
				actorRefs.map((actorRef) =>
					redisZrangebyscore(
						`${SIGNAL_KEY_PREFIX}${actorRef}`,
						sevenDaysAgo,
						now,
					),
				),
			)
		).flat();
	} catch {
		return emptyNetworkReputation(actorId);
	}

	if (rawSignals.length === 0) return emptyNetworkReputation(actorId);

	const expectedActorRefs = new Set(actorRefs);
	const signals = parseFederationSignals(rawSignals).filter((signal) =>
		expectedActorRefs.has(signal.actorRef),
	);

	if (signals.length === 0) return emptyNetworkReputation(actorId);

	// Compute contributor diversity (24h window)
	const contributors24h = new Set<string>();
	const signalBreakdown: Partial<Record<FederationSignalType, number>> = {};
	let maxSeverityWeight = 0;
	let maxSeverity: FederationSignal["severity"] = "low";
	let firstSeen = Infinity;
	let lastSeen = 0;

	for (const sig of signals) {
		// Track breakdown
		signalBreakdown[sig.signalType] =
			(signalBreakdown[sig.signalType] ?? 0) + 1;

		// Track severity
		const sw = SEVERITY_WEIGHT[sig.severity] ?? 0;
		if (sw > maxSeverityWeight) {
			maxSeverityWeight = sw;
			maxSeverity = sig.severity;
		}

		// Track timestamps
		if (sig.observedAt < firstSeen) firstSeen = sig.observedAt;
		if (sig.observedAt > lastSeen) lastSeen = sig.observedAt;

		// 24h contributor diversity
		if (sig.observedAt >= oneDayAgo) {
			contributors24h.add(sig.contributorRef);
		}
	}

	// Network score: negative = bad, weighted by diversity + severity + type
	const diversityMultiplier = Math.min(contributors24h.size, 10); // cap at 10x
	let rawScore = 0;
	for (const sig of signals) {
		const typeWeight = SIGNAL_TYPE_WEIGHT[sig.signalType] ?? 1.0;
		const sevWeight = SEVERITY_WEIGHT[sig.severity] ?? 1.0;
		rawScore -= typeWeight * sevWeight;
	}

	// Apply diversity boost — signals from many tenants are stronger evidence
	const networkScore = Math.max(
		-100,
		rawScore * (1 + diversityMultiplier * 0.2),
	);

	return {
		actorId,
		networkScore: Math.round(networkScore * 100) / 100,
		distinctContributors24h: contributors24h.size,
		totalSignals7d: signals.length,
		maxSeverity,
		signalBreakdown,
		firstSeenAt:
			firstSeen < Infinity ? new Date(firstSeen).toISOString() : null,
		lastSignalAt: lastSeen > 0 ? new Date(lastSeen).toISOString() : null,
	};
}

function emptyNetworkReputation(actorId: number): NetworkReputation {
	return {
		actorId,
		networkScore: 0,
		distinctContributors24h: 0,
		totalSignals7d: 0,
		maxSeverity: "none",
		signalBreakdown: {},
		firstSeenAt: null,
		lastSignalAt: null,
	};
}

// ─── Federation membership ───────────────────────────────────────────────────

/**
 * Join the federation. Requires explicit data-sharing consent.
 * Tenants on Platform/Enterprise tiers get "full" access (contribute + consume).
 * Free/lower tiers can contribute but don't receive the aggregated feed.
 */
export async function joinFederation(
	clientId: string,
	tier: FederationMembership["tier"],
	dataShareConsent: boolean,
): Promise<FederationMembership> {
	if (dataShareConsent !== true)
		throw new Error("Explicit federation data-sharing consent is required");
	const membership: FederationMembership = {
		clientId,
		joinedAt: new Date().toISOString(),
		tier,
		dataShareConsent,
		contributionCount: 0,
		consumptionCount: 0,
		lastContributedAt: null,
		active: true,
	};

	// Cache in Redis
	const key = membershipCacheKey(clientId);
	await redisSet(key, cacheableMembership(membership), MEMBERSHIP_TTL_MS).catch(
		() => {},
	);

	// Persist to Postgres
	await persistMembershipToPg(membership).catch((e) => {
		logger.warn(
			{ err: getErrorMessage(e) },
			"Federation membership persist failed",
		);
	});

	logger.info(
		{
			memberRef: federationContributorReference(clientId),
			tier,
			federation: true,
		},
		"Tenant joined federation",
	);

	return membership;
}

/**
 * Leave the federation. Indexed v2 signals are removed immediately from Redis
 * and Postgres; malformed orphan entries remain bounded by the eight-day TTL.
 */
export async function leaveFederation(clientId: string): Promise<void> {
	const key = membershipCacheKey(clientId);

	// Mark inactive in cache
	const existing = await redisGet<CachedFederationMembership>(key).catch(
		() => null,
	);
	if (existing) {
		existing.active = false;
		await redisSet(key, existing, MEMBERSHIP_TTL_MS).catch(() => {});
	}

	const now = Date.now();
	const contributorRefs = federationContributorReferenceSet(
		clientId,
		now - SIGNAL_TTL_MS,
		now,
	);
	for (const contributorRef of contributorRefs) {
		const indexKey = `fed:v2:contrib-index:${contributorRef}`;
		const indexed = await redisZrangebyscore(indexKey, 0, now).catch(() => []);
		for (const raw of indexed) {
			try {
				const item = JSON.parse(raw) as {
					actorKey?: unknown;
					signal?: unknown;
				};
				if (
					typeof item.actorKey !== "string" ||
					typeof item.signal !== "string"
				)
					continue;
				await Promise.all([
					redisZrem(item.actorKey, [item.signal]),
					redisZrem("fed:v2:global-feed", [item.signal]),
				]);
			} catch {
				/* malformed index entries are expired with the index */
			}
		}
		await redisDel(indexKey).catch(() => {});
	}

	// Mark inactive in Postgres
	const pool = await getPgPool();
	if (pool) {
		const client = await pool.connect();
		try {
			await client.query("BEGIN");
			await client.query(
				"UPDATE rep_federation_members SET active = false, left_at = NOW() WHERE client_id = $1",
				[clientId],
			);
			await client.query(
				"DELETE FROM rep_federation_signals_v2 WHERE contributor_ref=ANY($1)",
				[contributorRefs],
			);
			await client.query("COMMIT");
		} catch (e) {
			await client.query("ROLLBACK").catch(() => {});
			logger.warn(
				{ err: getErrorMessage(e) },
				"Federation leave persist failed",
			);
		} finally {
			client.release();
		}
	}

	logger.info(
		{ memberRef: federationContributorReference(clientId), federation: true },
		"Tenant left federation",
	);
}

/** Check if a tenant is an active federation member. */
export async function getFederationMembership(
	clientId: string,
): Promise<FederationMembership | null> {
	const key = membershipCacheKey(clientId);

	// Try Redis first
	const cached = await redisGet<CachedFederationMembership>(key).catch(
		() => null,
	);
	if (cached) return { clientId, ...cached };

	// Fall back to Postgres
	const pool = await getPgPool();
	if (!pool) return null;

	try {
		const { rows } = await pool.query<{
			membership: CachedFederationMembership;
		}>("SELECT membership FROM rep_federation_members WHERE client_id = $1", [
			clientId,
		]);
		if (rows[0]) {
			// Warm Redis cache
			await redisSet(
				key,
				cacheableMembership({ ...rows[0].membership, clientId }),
				MEMBERSHIP_TTL_MS,
			).catch(() => {});
			return { ...rows[0].membership, clientId };
		}
	} catch {
		/* fall through */
	}

	return null;
}

/** Check if a tenant has federation consume access (Platform/Enterprise or full tier). */
export async function hasFederationAccess(clientId: string): Promise<boolean> {
	const m = await getFederationMembership(clientId);
	if (!m?.active) return false;
	return m.tier === "full" || m.tier === "consumer";
}

// ─── Recent signals feed ─────────────────────────────────────────────────────

/**
 * Get the most recent federation signals across all actors.
 *
 * This is the "feed" that Platform/Enterprise tenants subscribe to.
 * Returns the latest N signals network-wide, useful for:
 *   - Pre-emptive blocking of actors flagged by other tenants
 *   - Threat trend monitoring
 *   - Network health visibility
 */
export async function getRecentFederationSignals(
	limit = 50,
	sinceMs?: number,
): Promise<FederationSignal[]> {
	// Use a global feed sorted set for efficient cross-actor queries
	const now = Date.now();
	const since = sinceMs ?? now - 24 * 60 * 60 * 1000;

	let rawSignals: string[];
	try {
		rawSignals = await redisZrangebyscore("fed:v2:global-feed", since, now);
	} catch {
		return [];
	}

	const signals = parseFederationSignals(rawSignals);

	// Sort by most recent first, limit
	return signals.sort((a, b) => b.observedAt - a.observedAt).slice(0, limit);
}

/**
 * Contribute a signal to the global feed (called alongside per-actor storage).
 * Keeps the global feed bounded by TTL.
 */
export async function addToGlobalFeed(signal: FederationSignal): Promise<void> {
	try {
		await redisZadd(
			"fed:v2:global-feed",
			signal.observedAt,
			JSON.stringify(signal),
		);
		await redisPexpire("fed:v2:global-feed", SIGNAL_TTL_MS);
	} catch {
		/* non-fatal */
	}
}

// ─── Network statistics ──────────────────────────────────────────────────────

/**
 * Compute aggregate federation statistics.
 *
 * Cached for 1 minute to avoid recomputing on every dashboard poll.
 */
export async function getFederationStats(): Promise<FederationStats> {
	// Try cache first
	const cached = await redisGet<FederationStats>(STATS_KEY).catch(() => null);
	if (cached) return cached;

	const now = Date.now();
	const oneDayAgo = now - 24 * 60 * 60 * 1000;
	const sevenDaysAgo = now - 7 * 24 * 60 * 60 * 1000;

	// Get recent signals from global feed
	let feed24h: FederationSignal[] = [];
	let feed7d: FederationSignal[] = [];
	try {
		const raw24h = await redisZrangebyscore(
			"fed:v2:global-feed",
			oneDayAgo,
			now,
		);
		feed24h = parseFederationSignals(raw24h);

		const raw7d = await redisZrangebyscore(
			"fed:v2:global-feed",
			sevenDaysAgo,
			now,
		);
		feed7d = parseFederationSignals(raw7d);
	} catch {
		/* empty defaults */
	}

	// Count unique actors
	const uniqueActors7d = new Set(feed7d.map((s) => s.actorRef));

	// Signal type breakdown
	const typeCountMap = new Map<FederationSignalType, number>();
	for (const s of feed7d) {
		typeCountMap.set(s.signalType, (typeCountMap.get(s.signalType) ?? 0) + 1);
	}
	const topSignalTypes = [...typeCountMap.entries()]
		.map(([type, count]) => ({ type, count }))
		.sort((a, b) => b.count - a.count);

	// Member count from Postgres
	let totalMembers = 0;
	let activeContributors = 0;
	const pool = await getPgPool();
	if (pool) {
		try {
			const { rows } = await pool.query<{ total: string; active: string }>(
				`SELECT
					COUNT(*) as total,
					COUNT(*) FILTER (WHERE active = true AND (membership->>'tier') IN ('contributor', 'full')) as active
				FROM rep_federation_members`,
			);
			totalMembers = parseInt(rows[0]?.total ?? "0", 10);
			activeContributors = parseInt(rows[0]?.active ?? "0", 10);
		} catch {
			/* use defaults */
		}
	}

	// Network health: 0–100 based on member activity, signal volume, diversity
	const contributorDiversity = new Set(feed24h.map((s) => s.contributorRef))
		.size;
	const volumeScore = Math.min(feed24h.length / 100, 1) * 30; // 0-30 points
	const diversityScore = Math.min(contributorDiversity / 5, 1) * 40; // 0-40 points
	const memberScore = Math.min(totalMembers / 10, 1) * 30; // 0-30 points
	const networkHealthScore = Math.round(
		volumeScore + diversityScore + memberScore,
	);

	const stats: FederationStats = {
		totalMembers,
		activeContributors,
		signalsLast24h: feed24h.length,
		signalsLast7d: feed7d.length,
		uniqueActorsFlagged7d: uniqueActors7d.size,
		actorsPreBlockedThisWeek: uniqueActors7d.size,
		topSignalTypes,
		networkHealthScore,
	};

	// Cache for 1 minute
	await redisSet(STATS_KEY, stats, STATS_TTL_MS).catch(() => {});

	return stats;
}

function parseFederationSignals(rawSignals: string[]): FederationSignal[] {
	const signals: FederationSignal[] = [];
	for (const raw of rawSignals) {
		try {
			const value = JSON.parse(raw) as Partial<FederationSignal>;
			if (
				!isFederationActorReference(value.actorRef) ||
				typeof value.contributorRef !== "string" ||
				!/^fcr2_[0-9]+_[A-Za-z0-9_-]{43}$/.test(value.contributorRef) ||
				typeof value.id !== "string" ||
				typeof value.signalType !== "string" ||
				!Object.hasOwn(SIGNAL_TYPE_WEIGHT, value.signalType) ||
				typeof value.severity !== "string" ||
				!Object.hasOwn(SEVERITY_WEIGHT, value.severity) ||
				typeof value.observedAt !== "number" ||
				!Number.isFinite(value.observedAt)
			)
				continue;
			signals.push(value as FederationSignal);
		} catch {
			/* skip malformed */
		}
	}
	return signals;
}

// ─── Combined reputation (local + network) ──────────────────────────────────

/**
 * Merge a tenant's local reputation score with the network-wide signal.
 *
 * The network score acts as a prior — if the network has already flagged
 * an actor across multiple tenants, a new tenant seeing that actor for
 * the first time benefits immediately.
 *
 * Blending formula:
 *   combined = localScore + (networkScore × networkWeight)
 *   networkWeight = min(distinctContributors / 3, 1.0) × 0.4
 *
 * This means:
 *   - Network signal has 0% weight with 0 contributors (new actor)
 *   - Network signal ramps to 40% weight with 3+ distinct contributors
 *   - Local experience always dominates (60%+ weight)
 */
export function blendReputationScores(
	localScore: number,
	networkRep: NetworkReputation,
): { combined: number; networkWeight: number; networkInfluence: number } {
	if (networkRep.totalSignals7d === 0) {
		return { combined: localScore, networkWeight: 0, networkInfluence: 0 };
	}

	const diversityFactor = Math.min(networkRep.distinctContributors24h / 3, 1.0);
	const networkWeight = diversityFactor * 0.4;
	const networkInfluence = networkRep.networkScore * networkWeight;
	const combined = Math.round((localScore + networkInfluence) * 100) / 100;

	return { combined, networkWeight, networkInfluence };
}

// ─── Postgres persistence ────────────────────────────────────────────────────

async function persistSignalToPg(signal: FederationSignal): Promise<void> {
	const pool = await getPgPool();
	if (!pool) return;

	await pool.query(
		`INSERT INTO rep_federation_signals_v2 (id, actor_ref, signal_type, severity, contributor_ref, observed_at, entity_ref, threat_tag)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (id) DO NOTHING`,
		[
			signal.id,
			signal.actorRef,
			signal.signalType,
			signal.severity,
			signal.contributorRef,
			new Date(signal.observedAt).toISOString(),
			signal.entityRef ?? null,
			signal.threatTag ?? null,
		],
	);
	await pool.query(
		"DELETE FROM rep_federation_signals_v2 WHERE observed_at < NOW() - INTERVAL '8 days'",
	);
}

async function persistMembershipToPg(
	membership: FederationMembership,
): Promise<void> {
	const pool = await getPgPool();
	if (!pool) return;

	await pool.query(
		`INSERT INTO rep_federation_members (client_id, membership, joined_at, active)
		 VALUES ($1, $2, $3, $4)
		 ON CONFLICT (client_id) DO UPDATE
		   SET membership = EXCLUDED.membership, active = EXCLUDED.active`,
		[
			membership.clientId,
			JSON.stringify(cacheableMembership(membership)),
			membership.joinedAt,
			membership.active,
		],
	);
}

// ─── Schema migration ────────────────────────────────────────────────────────

/**
 * Ensure federation tables exist. Called once at startup alongside
 * existing Postgres schema setup.
 */
export async function ensureFederationSchema(): Promise<void> {
	const pool = await getPgPool();
	if (!pool) return;

	try {
		await pool.query(`
			CREATE TABLE IF NOT EXISTS rep_federation_signals_v2 (
				id UUID PRIMARY KEY,
				actor_ref TEXT NOT NULL CHECK (actor_ref ~ '^far2_[0-9]+_[A-Za-z0-9_-]{43}$'),
				signal_type TEXT NOT NULL CHECK (signal_type IN ('block-injection','block-reputation','block-output-scan','block-threat-intel','block-rate-limit','flag-behavioral','flag-entity','trap-confirmed')),
				severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low')),
				contributor_ref TEXT NOT NULL CHECK (contributor_ref ~ '^fcr2_[0-9]+_[A-Za-z0-9_-]{43}$'),
				observed_at TIMESTAMPTZ NOT NULL,
				entity_ref TEXT CHECK (entity_ref IS NULL OR entity_ref ~ '^fer2_[0-9]+_[A-Za-z0-9_-]{43}$'),
				threat_tag TEXT,
				created_at TIMESTAMPTZ DEFAULT NOW()
			);
			CREATE INDEX IF NOT EXISTS idx_fed_v2_signals_actor ON rep_federation_signals_v2 (actor_ref, observed_at DESC);
			CREATE INDEX IF NOT EXISTS idx_fed_v2_signals_observed ON rep_federation_signals_v2 (observed_at DESC);
			DELETE FROM rep_federation_signals_v2 WHERE observed_at < NOW() - INTERVAL '8 days';

			CREATE TABLE IF NOT EXISTS rep_federation_members (
				client_id TEXT PRIMARY KEY,
				membership JSONB NOT NULL,
				joined_at TIMESTAMPTZ NOT NULL,
				left_at TIMESTAMPTZ,
				active BOOLEAN DEFAULT true,
				created_at TIMESTAMPTZ DEFAULT NOW()
			);
		`);
		logger.info("Federation schema ready");
	} catch (e) {
		logger.warn(
			{ err: getErrorMessage(e) },
			"Federation schema creation failed",
		);
	}
}
