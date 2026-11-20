import { createHash } from "node:crypto";
import type { BlockVelocity } from "./actor-velocity.js";

export type IdentityConfidenceLevel = "high" | "medium" | "low";

export type IdentityConfidenceInput = {
	idSource: "portable" | "declared" | "api-key" | "fingerprint";
	hasApiKey: boolean;
	hasProxyToken: boolean;
	proxyTokenScopes?: string[];
	secureModeVerified: boolean;
	hasDeclaredAgentId: boolean;
	trustedDeclaredAgentId: boolean;
	hasSignedIdentityHint?: boolean;
	verifiedIdentityRef?: string;
	portableProviderTrustTier?: "standard" | "accredited";
	userAgent?: string;
	ip?: string;
	blockVelocity?: BlockVelocity;
	networkContributors24h?: number;
};

export type IdentityConfidence = {
	level: IdentityConfidenceLevel;
	score: number;
	summary: string;
	evidence: string[];
	negativeSignals: string[];
	stableActorRef: string;
};

function stableRef(parts: string[]): string {
	return `sha256:${createHash("sha256").update(parts.join("\0")).digest("hex")}`;
}

function clamp(value: number, min: number, max: number): number {
	return Math.min(max, Math.max(min, value));
}

export function assessIdentityConfidence(
	input: IdentityConfidenceInput,
): IdentityConfidence {
	let score = 10;
	const evidence: string[] = [];
	const negativeSignals: string[] = [];

	if (input.trustedDeclaredAgentId) {
		score += 35;
		evidence.push(
			input.idSource === "portable"
				? "provider-verified portable agent identity"
				: "trusted declared agent identity",
		);
	} else if (input.hasDeclaredAgentId) {
		negativeSignals.push("ignored untrusted declared agent identity");
	}

	if (input.secureModeVerified) {
		score += 30;
		evidence.push("secure mode signature verified");
	}

	if (input.hasProxyToken) {
		score += 25;
		evidence.push("scoped proxy token");
		if ((input.proxyTokenScopes?.length ?? 0) > 0) {
			score += 5;
			evidence.push("explicit proxy token scopes");
		}
	}

	if (input.hasApiKey) {
		score += input.idSource === "api-key" ? 20 : 12;
		evidence.push("tenant API key");
	}

	if (input.hasSignedIdentityHint) {
		score += 15;
		evidence.push("signed identity hint");
	}

	if (input.idSource === "portable" && input.portableProviderTrustTier) {
		score += input.portableProviderTrustTier === "accredited" ? 10 : 5;
		evidence.push(
			`${input.portableProviderTrustTier} portable identity provider`,
		);
	}

	if (input.idSource === "fingerprint") {
		score -= 10;
		negativeSignals.push("fallback IP and user-agent fingerprint");
	}

	const velocity = input.blockVelocity;
	if (velocity) {
		if (velocity.last_1h >= 3) {
			score -= 15;
			negativeSignals.push(`${velocity.last_1h} recent blocks in 1 hour`);
		}
		if (velocity.distinct_tenants_24h >= 3) {
			score -= 20;
			negativeSignals.push(
				`seen across ${velocity.distinct_tenants_24h} tenants in 24 hours`,
			);
		}
	}

	if ((input.networkContributors24h ?? 0) >= 3) {
		score -= 10;
		negativeSignals.push(
			`network reputation has ${input.networkContributors24h} contributors in 24 hours`,
		);
	}

	const normalized = clamp(score, 0, 100);
	const level: IdentityConfidenceLevel =
		normalized >= 75 ? "high" : normalized >= 45 ? "medium" : "low";

	const summary =
		level === "high"
			? "High confidence: signed/scoped identity is strong enough for sensitive route enforcement."
			: level === "medium"
				? "Medium confidence: authenticated traffic, but privileged routes should prefer secure mode or scoped tokens."
				: "Low confidence: fallback or risky actor signals; keep sensitive routes in block/challenge/secure mode.";

	return {
		level,
		score: normalized,
		summary,
		evidence,
		negativeSignals,
		stableActorRef: stableRef([
			input.idSource,
			input.verifiedIdentityRef ?? "",
			input.ip ?? "",
			input.userAgent ?? "",
			input.hasApiKey ? "api-key" : "",
			input.hasProxyToken ? "proxy-token" : "",
			input.secureModeVerified ? "secure-mode" : "",
		]),
	};
}
