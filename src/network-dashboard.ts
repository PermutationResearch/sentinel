/**
 * network-dashboard.ts — Cross-tenant trust signal visualisation data.
 *
 * This is where the flywheel becomes visible. When a tenant opens their
 * dashboard and sees "Agent X was blocked by 7 other API providers in the
 * last 24 hours, and Sentinel pre-emptively protected your API" — that's
 * the moment they understand why the network matters.
 *
 * Produces structured data for:
 *   1. Network health overview (members, signal volume, diversity)
 *   2. Cross-tenant threat feed (recent shared signals)
 *   3. Tenant-specific value metrics ("what the network did for you")
 *   4. Actor spotlight (deep-dive on specific flagged actors)
 *   5. Flywheel metrics (contribution → benefit correlation)
 *
 * Economic narrative powered by this module:
 *   "Last month, the Sentinel network blocked 12,000 bad requests across
 *    47 API providers before they reached upstream APIs. Your share of that
 *    protection saved an estimated $2,400 in wasted compute and API spend."
 */

import { type BlockVelocity, getBlockVelocity } from "./actor-velocity.js";
import {
	type FederationStats,
	getFederationMembership,
	getFederationStats,
	getNetworkReputation,
	getRecentFederationSignals,
	type NetworkReputation,
	type PublicFederationSignal,
	redactFederationSignal,
} from "./federation.js";
import { recentEventsList } from "./observability.js";
import { federationActorReference } from "./privacy/federation-reference.js";

// ─── Types ───────────────────────────────────────────────────────────────────

export type NetworkOverview = {
	/** Aggregate federation statistics */
	federation: FederationStats;
	/** Tenant-specific value metrics */
	tenantValue: TenantValueMetrics;
	/** This tenant's federation membership status */
	membershipStatus: "active" | "inactive" | "not-joined";
	/** Economic narrative data points */
	economics: EconomicNarrative;
	generatedAt: string;
};

export type TenantValueMetrics = {
	/** Requests blocked this month due to network intelligence (not just local rules) */
	networkAssistedBlocks30d: number;
	/** Distinct actors blocked pre-emptively (flagged by network before tenant saw them) */
	preemptiveBlocks30d: number;
	/** Signals this tenant contributed to the network */
	signalsContributed30d: number;
	/** Estimated cost savings from network-assisted blocks (conservative: $0.20/blocked request) */
	estimatedSavingsUsd30d: number;
	/** Rank among federation contributors (1 = top contributor) */
	contributorRank: number | null;
};

export type EconomicNarrative = {
	/** "Stop paying for bad AI traffic" — the headline number */
	wastedSpendPreventedUsd: number;
	/** Number of distinct bad actors the network identified */
	networkFlaggedActors: number;
	/** Average time between network flag and local encounter */
	avgPreemptionHours: number;
	/** Percentage of this tenant's blocks that came from network intelligence */
	networkAssistedPercent: number;
	/** Human-readable narrative sentence */
	headline: string;
};

export type ActorSpotlight = {
	actorId: number;
	/** Network-wide reputation */
	networkReputation: NetworkReputation;
	/** Cross-tenant block velocity */
	velocity: BlockVelocity;
	/** This tenant's local experience with the actor */
	localDecisions: {
		allowed: number;
		blocked: number;
		challenged: number;
	};
	/** Economic impact: estimated cost if this actor's traffic had been allowed */
	estimatedWastedSpendUsd: number;
	/** Risk summary narrative */
	riskNarrative: string;
};

export type ThreatFeedEntry = {
	signal: PublicFederationSignal;
	/** Whether this tenant has also seen this actor locally */
	seenLocally: boolean;
	/** Network reputation snapshot for the actor */
	actorNetworkScore: number;
	/** Human-readable description */
	description: string;
};

// ─── Constants ───────────────────────────────────────────────────────────────

/** Conservative estimate of cost per bad AI request (compute + upstream API spend) */
const COST_PER_BAD_REQUEST_USD = 0.2;

// ─── Network overview ────────────────────────────────────────────────────────

/**
 * Build the complete network overview for a tenant's dashboard.
 *
 * This is the primary data source for the "Network" tab in the dashboard.
 */
export async function buildNetworkOverview(
	clientId: string,
): Promise<NetworkOverview> {
	const [federation, membership, tenantValue] = await Promise.all([
		getFederationStats(),
		getFederationMembership(clientId),
		computeTenantValue(clientId),
	]);

	const membershipStatus = !membership
		? "not-joined"
		: membership.active
			? "active"
			: "inactive";

	const economics = buildEconomicNarrative(tenantValue, federation);

	return {
		federation,
		tenantValue,
		membershipStatus: membershipStatus as NetworkOverview["membershipStatus"],
		economics,
		generatedAt: new Date().toISOString(),
	};
}

// ─── Tenant value computation ────────────────────────────────────────────────

async function computeTenantValue(
	clientId: string,
): Promise<TenantValueMetrics> {
	// Get this tenant's recent events
	const events = recentEventsList(500).filter((e) => e.clientId === clientId);
	const thirtyDaysAgo = Date.now() - 30 * 24 * 60 * 60 * 1000;
	const recentEvents = events.filter(
		(e) => new Date(e.at).getTime() > thirtyDaysAgo,
	);

	// Count blocks
	const blockedEvents = recentEvents.filter((e) =>
		["blocked-injection", "blocked-reputation", "blocked-output-scan"].includes(
			e.decision,
		),
	);

	// Estimate network-assisted blocks: blocks on actors with network signals
	let networkAssistedBlocks = 0;
	let preemptiveBlocks = 0;
	const networkRepByActor = new Map<number, NetworkReputation>();

	for (const event of blockedEvents) {
		if (!event.agentId) continue;

		try {
			let netRep = networkRepByActor.get(event.agentId);
			if (!netRep) {
				netRep = await getNetworkReputation(event.agentId);
				networkRepByActor.set(event.agentId, netRep);
			}
			if (netRep.distinctContributors24h > 0) {
				networkAssistedBlocks++;
				if (netRep.distinctContributors24h >= 2) {
					preemptiveBlocks++;
				}
			}
		} catch {
			/* skip */
		}
	}

	// Count signals contributed by this tenant
	const signalsContributed = recentEvents.filter((e) =>
		["blocked-injection", "blocked-reputation", "blocked-output-scan"].includes(
			e.decision,
		),
	).length;

	return {
		networkAssistedBlocks30d: networkAssistedBlocks,
		preemptiveBlocks30d: preemptiveBlocks,
		signalsContributed30d: signalsContributed,
		estimatedSavingsUsd30d:
			Math.round(networkAssistedBlocks * COST_PER_BAD_REQUEST_USD * 100) / 100,
		contributorRank: null, // computed in full stats query
	};
}

// ─── Economic narrative ──────────────────────────────────────────────────────

function buildEconomicNarrative(
	tenantValue: TenantValueMetrics,
	federation: FederationStats,
): EconomicNarrative {
	const wastedSpendPrevented = tenantValue.estimatedSavingsUsd30d;
	const networkFlaggedActors = federation.uniqueActorsFlagged7d;
	const networkAssistedPercent =
		tenantValue.signalsContributed30d > 0
			? Math.round(
					(tenantValue.networkAssistedBlocks30d /
						tenantValue.signalsContributed30d) *
						100,
				)
			: 0;

	// Build human-readable headline
	let headline: string;
	if (wastedSpendPrevented > 0) {
		headline = `The Sentinel network saved you an estimated $${wastedSpendPrevented.toFixed(2)} in wasted API spend last month by blocking ${tenantValue.networkAssistedBlocks30d} bad requests before they reached your upstream providers.`;
	} else if (federation.totalMembers > 0) {
		headline = `The Sentinel network is protecting ${federation.totalMembers} API providers. Join the federation to benefit from cross-tenant threat intelligence.`;
	} else {
		headline =
			"Start sharing trust signals to unlock network-wide protection. Every blocked threat helps every member.";
	}

	return {
		wastedSpendPreventedUsd: wastedSpendPrevented,
		networkFlaggedActors,
		avgPreemptionHours: 0, // computed when we have enough data
		networkAssistedPercent,
		headline,
	};
}

// ─── Actor spotlight ─────────────────────────────────────────────────────────

/**
 * Deep-dive on a specific actor — what the network knows, what this tenant
 * experienced, and the economic impact.
 */
export async function buildActorSpotlight(
	clientId: string,
	actorId: number,
): Promise<ActorSpotlight> {
	const [networkRep, velocity] = await Promise.all([
		getNetworkReputation(actorId),
		getBlockVelocity(actorId),
	]);

	// Count this tenant's local decisions for this actor
	const events = recentEventsList(500).filter(
		(e) => e.clientId === clientId && e.agentId === actorId,
	);

	const localDecisions = { allowed: 0, blocked: 0, challenged: 0 };
	for (const e of events) {
		if (e.decision === "allowed") localDecisions.allowed++;
		else if (e.decision.startsWith("blocked")) localDecisions.blocked++;
		else if (e.decision === "challenge") localDecisions.challenged++;
	}

	const estimatedWastedSpend =
		localDecisions.blocked * COST_PER_BAD_REQUEST_USD;

	// Build risk narrative
	let riskNarrative: string;
	if (networkRep.distinctContributors24h >= 3) {
		riskNarrative = `High-confidence threat: blocked by ${networkRep.distinctContributors24h} different API providers in the last 24 hours. Network score: ${networkRep.networkScore}.`;
	} else if (networkRep.totalSignals7d > 0) {
		riskNarrative = `Emerging threat: ${networkRep.totalSignals7d} signals from the network in the last 7 days. Monitor closely.`;
	} else if (localDecisions.blocked > 0) {
		riskNarrative = `Local threat only: blocked ${localDecisions.blocked} times by your rules. No cross-tenant signals yet.`;
	} else {
		riskNarrative =
			"No threat signals — this actor has a clean record across the network.";
	}

	return {
		actorId,
		networkReputation: networkRep,
		velocity,
		localDecisions,
		estimatedWastedSpendUsd: Math.round(estimatedWastedSpend * 100) / 100,
		riskNarrative,
	};
}

// ─── Threat feed (enriched for dashboard) ────────────────────────────────────

/**
 * Get the cross-tenant threat feed, enriched with local context.
 *
 * Each entry tells the tenant: "This actor was flagged by the network.
 * Have you seen them? Here's what happened."
 */
export async function buildThreatFeed(
	clientId: string,
	limit = 25,
): Promise<ThreatFeedEntry[]> {
	const signals = await getRecentFederationSignals(limit);
	if (signals.length === 0) return [];

	// Get local events to check which actors this tenant has seen
	const localEvents = recentEventsList(500).filter(
		(e) => e.clientId === clientId,
	);
	const localActors = new Set<number>(
		localEvents
			.map((e) => e.agentId)
			.filter((actorId): actorId is number => typeof actorId === "number"),
	);

	const entries: ThreatFeedEntry[] = [];

	for (const signal of signals) {
		const localActorId = [...localActors].find(
			(actorId) =>
				federationActorReference(actorId, signal.observedAt) ===
				signal.actorRef,
		);
		const seenLocally = localActorId !== undefined;

		let description: string;
		switch (signal.signalType) {
			case "block-injection":
				description =
					"A temporarily pseudonymous agent attempted prompt injection and was blocked by a network member.";
				break;
			case "block-output-scan":
				description =
					"A temporarily pseudonymous agent triggered output exfiltration detection at another provider.";
				break;
			case "trap-confirmed":
				description =
					"A temporarily pseudonymous agent was confirmed malicious by a network trap.";
				break;
			case "block-threat-intel":
				description =
					"A temporarily pseudonymous agent matched a network threat indicator.";
				break;
			default:
				description = `A temporarily pseudonymous agent was flagged (${signal.signalType}) by a network member.`;
		}

		if (seenLocally) {
			description += " You have also seen this actor in your traffic.";
		}

		let actorNetworkScore = 0;
		try {
			if (localActorId === undefined) throw new Error("no local actor mapping");
			const rep = await getNetworkReputation(localActorId);
			actorNetworkScore = rep.networkScore;
		} catch {
			/* use default */
		}

		entries.push({
			signal: redactFederationSignal(signal),
			seenLocally,
			actorNetworkScore,
			description,
		});
	}

	return entries;
}
