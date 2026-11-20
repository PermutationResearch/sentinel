import { reviewStats } from "./false-positive-reviews.js";
import { recentEventsList, tenantMetricSnapshot } from "./observability.js";
import { getProxyClientAuthoritative } from "./proxy-store.js";
import { resolveTenantPolicy } from "./tenant-policy.js";
import { buildTrustCenterData } from "./trust-center.js";

type ContractControlStatus = "active" | "partial" | "inactive";

export type ProtectedApiContract = {
	version: "v1";
	category: "protected-ai-api";
	story: "The trust layer for AI APIs.";
	clientId: string;
	companyName: string;
	generatedAt: string;
	contract: {
		requestInspection: ContractControlStatus;
		callerReputation: ContractControlStatus;
		outputLeakageScanning: ContractControlStatus;
		signedDecisionReceipts: ContractControlStatus;
		auditTrail: ContractControlStatus;
		routeLevelPolicy: ContractControlStatus;
		networkAssistedBlocking: ContractControlStatus;
		latencySloReporting: ContractControlStatus;
		falsePositiveReview: ContractControlStatus;
		shadowOrObserveMode: ContractControlStatus;
		pinnedUpstreamFetch: ContractControlStatus;
	};
	routes: {
		total: number;
		shadowMode: number;
		requireSecureMode: number;
		strictOutputScan: number;
	};
	operationalProof: {
		threatsBlocked30d: number;
		falsePositiveRate: number;
		p95TrustDecisionLatencyMs: number;
		lastPolicyUpdate: string | null;
		auditChainIntact: boolean;
		receiptsAvailable30d: number;
	};
	integration: {
		proxyBasePath: string;
		observeModeAvailable: boolean;
		policySimulatorPath: string;
		decisionReviewPath: string;
		trustEmbedPath: string;
	};
};

function status(condition: boolean, partial = false): ContractControlStatus {
	if (condition) return "active";
	return partial ? "partial" : "inactive";
}

export async function buildProtectedApiContract(
	clientId: string,
): Promise<ProtectedApiContract | null> {
	const client = await getProxyClientAuthoritative(clientId);
	if (!client) return null;

	const policy = resolveTenantPolicy(client);
	const trust = await buildTrustCenterData(clientId);
	if (!trust) return null;

	const routePolicies = client.routePolicies ?? [];
	const thirtyDaysAgo = Date.now() - 30 * 24 * 60 * 60 * 1000;
	const recent = recentEventsList(1_000).filter(
		(event) => event.clientId === clientId,
	);
	const reviews = reviewStats(clientId);
	const metrics = tenantMetricSnapshot(clientId);
	const hasReceipts = recent.some((event) => !!event.receipt);
	const receiptsAvailable30d = recent.filter(
		(event) => !!event.receipt && new Date(event.at).getTime() >= thirtyDaysAgo,
	).length;
	const hasOutputScan = routePolicies.some(
		(rule) => rule.outputScan === "strict",
	);

	return {
		version: "v1",
		category: "protected-ai-api",
		story: "The trust layer for AI APIs.",
		clientId,
		companyName: client.name,
		generatedAt: new Date().toISOString(),
		contract: {
			requestInspection: status(policy.blockOnInjection, policy.observeOnly),
			callerReputation: status(
				policy.mode === "block",
				policy.mode === "surcharge" || policy.observeOnly,
			),
			outputLeakageScanning: status(hasOutputScan, routePolicies.length > 0),
			signedDecisionReceipts: status(hasReceipts, true),
			auditTrail: status(trust.metrics.auditChainIntact),
			routeLevelPolicy: status(routePolicies.length > 0),
			networkAssistedBlocking: status(true),
			latencySloReporting: status(true),
			falsePositiveReview: status(reviews.totalReviewed > 0, true),
			shadowOrObserveMode: status(
				policy.observeOnly || routePolicies.some((rule) => rule.shadowMode),
			),
			pinnedUpstreamFetch: status(true),
		},
		routes: {
			total: routePolicies.length,
			shadowMode: routePolicies.filter((rule) => rule.shadowMode).length,
			requireSecureMode: routePolicies.filter((rule) => rule.requireSecureMode)
				.length,
			strictOutputScan: routePolicies.filter(
				(rule) => rule.outputScan === "strict",
			).length,
		},
		operationalProof: {
			threatsBlocked30d: trust.metrics.threatsBlockedLast30d,
			falsePositiveRate: reviews.falsePositiveRate,
			p95TrustDecisionLatencyMs: metrics?.p95TrustDecisionLatencyMs ?? 0,
			lastPolicyUpdate: trust.metrics.policyLastUpdated,
			auditChainIntact: trust.metrics.auditChainIntact,
			receiptsAvailable30d,
		},
		integration: {
			proxyBasePath: `/proxy/${clientId}`,
			observeModeAvailable: true,
			policySimulatorPath: `/proxy/${clientId}/policy/simulate`,
			decisionReviewPath: `/proxy/${clientId}/decisions/{requestId}/review`,
			trustEmbedPath: `/trust/${clientId}/embed.json`,
		},
	};
}
