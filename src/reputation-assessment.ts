export const SECURITY_REPUTATION_MODEL_VERSION =
	"security-reputation-evidence-v2" as const;

export type ReputationEvidenceStatus =
	| "cold_start"
	| "thin_file"
	| "developing"
	| "established";

export type SecurityReputationAssessment = {
	modelVersion: typeof SECURITY_REPUTATION_MODEL_VERSION;
	method: "governed_evidence_weighted";
	directScore: number;
	networkScore: number;
	combinedScore: number;
	feedbackCount: number;
	confidence: number;
	evidenceStatus: ReputationEvidenceStatus;
	reasonCodes: string[];
	contributions: {
		direct: number;
		network: number;
	};
	range: { minimum: -100; maximum: 100; clamped: boolean };
};

export const SECURITY_REPUTATION_MODEL_ARTIFACT = Object.freeze({
	version: SECURITY_REPUTATION_MODEL_VERSION,
	method: "governed_evidence_weighted",
	automationClass: "deterministic_rules",
	machineLearned: false,
	aiOracle: false,
	enforcementAuthority: "tenant_policy_only",
	creditAuthority: "decision_support_only",
	formula: "clamp(direct_score * 0.70 + network_score * 0.30, -100, 100)",
	directWeight: 0.7,
	networkWeight: 0.3,
	minimumScore: -100,
	maximumScore: 100,
	confidenceMaximum: 0.95,
	coldStartMinimumEvents: 1,
	establishedMinimumEvents: 15,
});

export function normalizeSecurityScore(value: number): number {
	if (!Number.isFinite(value)) return 0;
	return Math.max(-100, Math.min(100, value));
}

function round(value: number, digits = 2): number {
	const factor = 10 ** digits;
	return Math.round(value * factor) / factor;
}

function evidenceStatus(feedbackCount: number): ReputationEvidenceStatus {
	if (feedbackCount === 0) return "cold_start";
	if (feedbackCount < 5) return "thin_file";
	if (feedbackCount < 15) return "developing";
	return "established";
}

/**
 * Produce the canonical explainable security-reputation assessment.
 *
 * The score is deliberately not presented as an AI prediction. It is a
 * versioned, bounded aggregation of attributable evidence. Confidence is
 * separate from score so a new actor with score 0 cannot look equivalent to
 * an established actor whose verified history happens to net to 0.
 */
export function assessSecurityReputation(input: {
	directScore: number;
	networkScore: number;
	feedbackCount: number;
}): SecurityReputationAssessment {
	const feedbackCount = Math.max(0, Math.trunc(input.feedbackCount));
	const normalizedDirect = normalizeSecurityScore(input.directScore);
	const normalizedNetwork = normalizeSecurityScore(input.networkScore);
	const directContribution = normalizedDirect * 0.7;
	const networkContribution = normalizedNetwork * 0.3;
	const rawCombined = directContribution + networkContribution;
	const combinedScore = normalizeSecurityScore(rawCombined);
	const clamped =
		normalizedDirect !== input.directScore ||
		normalizedNetwork !== input.networkScore ||
		combinedScore !== rawCombined;
	const observationFactor = 1 - Math.exp(-feedbackCount / 10);
	const networkEvidenceFactor = normalizedNetwork === 0 ? 0 : 0.1;
	const confidence = round(
		Math.max(
			0.05,
			Math.min(0.95, 0.05 + observationFactor * 0.8 + networkEvidenceFactor),
		),
	);
	const status = evidenceStatus(feedbackCount);
	const reasonCodes = [
		status === "cold_start"
			? "REPUTATION_COLD_START"
			: status === "thin_file"
				? "REPUTATION_THIN_FILE"
				: status === "developing"
					? "REPUTATION_DEVELOPING_HISTORY"
					: "REPUTATION_ESTABLISHED_HISTORY",
		...(normalizedNetwork !== 0 ? ["REPUTATION_NETWORK_EVIDENCE"] : []),
		...(clamped ? ["REPUTATION_SCORE_RANGE_CLAMPED"] : []),
	];
	return {
		modelVersion: SECURITY_REPUTATION_MODEL_VERSION,
		method: "governed_evidence_weighted",
		directScore: round(normalizedDirect),
		networkScore: round(normalizedNetwork),
		combinedScore: round(combinedScore),
		feedbackCount,
		confidence,
		evidenceStatus: status,
		reasonCodes,
		contributions: {
			direct: round(directContribution),
			network: round(networkContribution),
		},
		range: { minimum: -100, maximum: 100, clamped },
	};
}
