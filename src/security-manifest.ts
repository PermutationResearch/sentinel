import {
	getProxyClientAuthoritative,
	type ProxyClient,
} from "./proxy-store.js";
import { resolveTenantPolicy } from "./tenant-policy.js";

export type SecurityManifestMode = "observe" | "challenge" | "block";

export type SecurityManifest = {
	version: "2026-07-06";
	kind: "agent-api-security-manifest";
	service: {
		name: string;
		baseUrl: string;
	};
	discovery: {
		wellKnown: string[];
		openapi: string;
		mcp: string;
		trustReceipts: string;
	};
	securityGateway: {
		baseUrl: string;
		defaultMode: SecurityManifestMode;
		supports: string[];
	};
	auth: {
		primary: string;
		proxyTokenHeader: string;
		adminHeader: string;
	};
	identity: {
		levels: string[];
		confidence: string[];
		signedDelegation: {
			supported: boolean;
			requiredForPrivilegedRoutes: boolean;
			headers: string[];
		};
	};
	routes: Array<{
		pattern: string;
		methods: string[];
		protection: string;
		defaultMode: SecurityManifestMode;
		requiresSignedDelegation: boolean;
		outputScan: "default" | "strict";
	}>;
	evidence: {
		decisionReceipts: boolean;
		routePolicies: boolean;
		falsePositiveReview: boolean;
		policySimulation: boolean;
		securityChecklist: string;
	};
	integrations: {
		reverseProxy: string;
		inspect: string;
		reputation: string;
		trustCenter: string;
	};
};

function absoluteUrl(baseUrl: string, path: string): string {
	return `${baseUrl.replace(/\/$/, "")}${path}`;
}

function modeFromClient(client?: ProxyClient): SecurityManifestMode {
	if (!client?.policy) return "observe";
	const policy = resolveTenantPolicy(client);
	if (policy.observeOnly || policy.mode === "observe") return "observe";
	if (policy.mode === "surcharge") return "challenge";
	return "block";
}

function clientRoutes(client?: ProxyClient): SecurityManifest["routes"] {
	if (!client) {
		return [
			{
				pattern: "/inspect",
				methods: ["POST"],
				protection: "request-inspection",
				defaultMode: "observe",
				requiresSignedDelegation: false,
				outputScan: "default",
			},
			{
				pattern: "/proxy/{clientId}/{path...}",
				methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
				protection: "reverse-proxy-policy",
				defaultMode: "observe",
				requiresSignedDelegation: false,
				outputScan: "default",
			},
			{
				pattern: "/tools/run",
				methods: ["POST"],
				protection: "privileged-action-boundary",
				defaultMode: "block",
				requiresSignedDelegation: true,
				outputScan: "strict",
			},
		];
	}

	const routePolicies = client.routePolicies ?? [];
	if (routePolicies.length === 0) {
		return [
			{
				pattern: `/proxy/${client.clientId}/{path...}`,
				methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
				protection: "reverse-proxy-policy",
				defaultMode: modeFromClient(client),
				requiresSignedDelegation:
					client.secureMode?.enabled === true &&
					client.secureMode.requiredForClient !== false,
				outputScan: "default",
			},
		];
	}

	return routePolicies.map((route) => ({
		pattern: route.path,
		methods: ["*"],
		protection:
			route.requireSecureMode === true || route.outputScan === "strict"
				? "privileged-route-policy"
				: "route-policy",
		defaultMode:
			route.policy?.mode === "surcharge"
				? "challenge"
				: (route.policy?.mode ?? "block"),
		requiresSignedDelegation: route.requireSecureMode === true,
		outputScan: route.outputScan === "strict" ? "strict" : "default",
	}));
}

export async function buildSecurityManifest(
	baseUrl: string,
	clientId?: string,
): Promise<SecurityManifest | null> {
	const client = clientId
		? await getProxyClientAuthoritative(clientId)
		: undefined;
	if (clientId && !client) return null;
	const normalizedBaseUrl = baseUrl.replace(/\/$/, "");
	const serviceName = client?.name ?? "Sentinel API Security";

	return {
		version: "2026-07-06",
		kind: "agent-api-security-manifest",
		service: {
			name: serviceName,
			baseUrl: normalizedBaseUrl,
		},
		discovery: {
			wellKnown: [
				absoluteUrl(normalizedBaseUrl, "/.well-known/api-security.json"),
				absoluteUrl(normalizedBaseUrl, "/.well-known/agent-security.json"),
			],
			openapi: absoluteUrl(normalizedBaseUrl, "/openapi.json"),
			mcp: absoluteUrl(normalizedBaseUrl, "/mcp"),
			trustReceipts: absoluteUrl(
				normalizedBaseUrl,
				"/.well-known/sentinel-keys.json",
			),
		},
		securityGateway: {
			baseUrl: normalizedBaseUrl,
			defaultMode: modeFromClient(client),
			supports: [
				"prompt-injection-detection",
				"output-scanning",
				"agent-provenance",
				"trust-receipts",
				"api-key-reputation",
				"crawler-abuse-detection",
				"route-level-policy",
				"observe-challenge-block-modes",
			],
		},
		auth: {
			primary: "x-api-key",
			proxyTokenHeader: "x-proxy-token",
			adminHeader: "x-api-key",
		},
		identity: {
			levels: [
				"tenant",
				"client",
				"principal",
				"agent",
				"delegation-tree",
				"behavior-cluster",
			],
			confidence: ["high", "medium", "low"],
			signedDelegation: {
				supported: true,
				requiredForPrivilegedRoutes: true,
				headers: ["x-secure-user-id", "x-secure-user-ts", "x-secure-user-hash"],
			},
		},
		routes: clientRoutes(client),
		evidence: {
			decisionReceipts: true,
			routePolicies: true,
			falsePositiveReview: true,
			policySimulation: true,
			securityChecklist: absoluteUrl(
				normalizedBaseUrl,
				"/onboarding/checklist",
			),
		},
		integrations: {
			reverseProxy: client
				? absoluteUrl(normalizedBaseUrl, `/proxy/${client.clientId}`)
				: absoluteUrl(normalizedBaseUrl, "/proxy/{clientId}"),
			inspect: absoluteUrl(normalizedBaseUrl, "/inspect"),
			reputation: absoluteUrl(normalizedBaseUrl, "/reputation/{actorRef}"),
			trustCenter: client
				? absoluteUrl(normalizedBaseUrl, `/trust/${client.clientId}`)
				: absoluteUrl(normalizedBaseUrl, "/trust/{clientId}"),
		},
	};
}
