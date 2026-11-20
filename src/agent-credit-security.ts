import {
	listAgentSecurityEvents,
	verifyAgentSecurityHistory,
} from "./agent-security-history.js";
import { listDecisionReviews } from "./false-positive-reviews.js";
import { normalizeSecurityScore } from "./reputation-assessment.js";
import { getSummaryOffchain } from "./reputation-store.js";

export const AGENT_CREDIT_SECURITY_POLICY = "agent-credit-security-v1";

export type AgentCreditSecurityAssessment = {
	policyVersion: typeof AGENT_CREDIT_SECURITY_POLICY;
	agentId: number;
	clientId?: string;
	directSecurityScore: number;
	feedbackCount: number;
	recentSecurityBlocks: number;
	unresolvedSecurityBlocks: number;
	decision: "pass" | "review" | "block";
	reasonCodes: string[];
	assessedAt: string;
};

export function boundedDirectSecurityScore(
	total: bigint | number,
	decimals: bigint | number,
): number {
	return normalizeSecurityScore(Number(total) / 10 ** Number(decimals));
}

export async function assessAgentCreditSecurity(
	agentId: number,
	clientId?: string,
): Promise<AgentCreditSecurityAssessment> {
	const [count, total, decimals] = await getSummaryOffchain(BigInt(agentId));
	// Preserve the underlying append-only event history, but never let an
	// accumulated penalty escape the governed public/policy domain.
	const directSecurityScore = boundedDirectSecurityScore(total, decimals);
	const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
	const historyValid = await verifyAgentSecurityHistory(clientId);
	const securityBlocks = await listAgentSecurityEvents(
		agentId,
		cutoff,
		clientId,
	);
	const falsePositiveRequestIds = new Set(
		clientId
			? listDecisionReviews(clientId)
					.filter((review) => review.status === "false-positive")
					.map((review) => review.requestId)
			: [],
	);
	const unresolvedSecurityBlocks = securityBlocks.filter(
		(event) => !falsePositiveRequestIds.has(event.requestId),
	).length;
	const reasonCodes: string[] = [];
	let decision: AgentCreditSecurityAssessment["decision"] = "pass";
	if (!historyValid) {
		decision = "block";
		reasonCodes.push("AGENT_SECURITY_HISTORY_INTEGRITY_FAILED");
	} else if (directSecurityScore < -50 || unresolvedSecurityBlocks >= 3) {
		decision = "block";
		reasonCodes.push("AGENT_SECURITY_HARD_BLOCK");
	} else if (directSecurityScore < 0 || unresolvedSecurityBlocks > 0) {
		decision = "review";
		reasonCodes.push("AGENT_SECURITY_REVIEW_REQUIRED");
	} else if (Number(count) === 0 && securityBlocks.length === 0) {
		decision = "review";
		reasonCodes.push("AGENT_SECURITY_NO_HISTORY");
	} else {
		reasonCodes.push("AGENT_SECURITY_WITHIN_POLICY");
	}
	if (securityBlocks.length > unresolvedSecurityBlocks)
		reasonCodes.push("AGENT_SECURITY_FALSE_POSITIVES_EXCLUDED");
	return {
		policyVersion: AGENT_CREDIT_SECURITY_POLICY,
		agentId,
		clientId,
		directSecurityScore,
		feedbackCount: Number(count),
		recentSecurityBlocks: securityBlocks.length,
		unresolvedSecurityBlocks,
		decision,
		reasonCodes,
		assessedAt: new Date().toISOString(),
	};
}
