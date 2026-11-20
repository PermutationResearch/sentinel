import { createHash, createHmac, randomUUID } from "node:crypto";
import {
	getAssetPassport,
	getEligibility,
	type Loan,
} from "./asset-passport.js";
import { type FinancialRiskTier, getCreditProfile } from "./credit-engine.js";
import { evaluateCandidatePolicy } from "./credit-ope.js";
import { getCreditProposal } from "./custody-governance.js";
import { getActiveCustodyPolicy } from "./custody-policy.js";
import {
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { derivePairwiseSubjectReference } from "./privacy/subject-reference.js";

export const SHADOW_FEATURE_SCHEMA_VERSION = "credit-shadow-context-v1";
export const SHADOW_ALGORITHM = "segmented-softmax-ucb-v1";

export type ShadowModelArtifact = {
	algorithm: typeof SHADOW_ALGORITHM;
	featureSchemaVersion: typeof SHADOW_FEATURE_SCHEMA_VERSION;
	temperature: number;
	explorationScale: number;
	aprUtilityWeight: number;
	riskPenaltyScale: number;
	durationPenalty: number;
	manualReviewPenalty: number;
};

export type FairnessCohort = {
	dimension: string;
	cohortHash: string;
};

export type ShadowContextSnapshot = {
	snapshotId: string;
	proposalId: string;
	assetId: string;
	organizationId: string;
	borrowerRefHash: string;
	borrowerType: "business" | "individual" | "agent";
	borrowerAgentId?: number;
	assetClass: string;
	jurisdiction: string;
	assetState: string;
	policyId: string;
	policyVersion: string;
	requestedPrincipalCents: number;
	requestedDurationDays: number;
	marketValueCents: number;
	netLiquidationValueCents: number;
	maximumPrincipalCents: number;
	financialScore: number | null;
	financialRiskTier: FinancialRiskTier;
	creditConfidence: number;
	securityDecision: "pass" | "review" | "block" | "not_applicable";
	securityScore: number | null;
	unresolvedSecurityBlocks: number;
	evidenceComplete: boolean;
	fairnessCohorts: FairnessCohort[];
	capturedAt: string;
	previousSnapshotHash: string | null;
	snapshotHash: string;
};

export type ShadowCandidateOffer = {
	offerId: string;
	armKey: string;
	principalCents: number;
	durationDays: number;
	aprBps: number;
	ltvBps: number;
	supplementalEvidence: "standard" | "enhanced";
	manualReview: boolean;
	predictedUtility: number;
	selectionProbability: number;
	policyAssertions: string[];
};

export type ShadowRecommendation = {
	recommendationId: string;
	mode: "shadow";
	fundingAuthority: "none";
	snapshotId: string;
	proposalId: string;
	modelId: string;
	modelVersion: string;
	decisionFeatureHash: string;
	candidates: ShadowCandidateOffer[];
	recommendedOfferId: string;
	recommendationProbability: number;
	confidence: number;
	explanations: string[];
	createdAt: string;
	previousRecommendationHash: string | null;
	recommendationHash: string;
};

export type ShadowActualDecision = {
	decisionId: string;
	recommendationId: string;
	proposalId: string;
	decision: "approved" | "rejected" | "review";
	outcomeObservability:
		| "awaiting_facility_outcome"
		| "structurally_unobserved"
		| "not_applicable";
	selectedOfferId?: string;
	behaviorProbability: number | null;
	propensitySource: "unavailable" | "approved_randomized_policy";
	opeEligible: boolean;
	source: "committee" | "rules" | "manual";
	decidedBy: string;
	reasonCodes: string[];
	decidedAt: string;
	previousDecisionHash: string | null;
	decisionHash: string;
};

export function shadowOutcomeObservability(
	decision: ShadowActualDecision["decision"],
): ShadowActualDecision["outcomeObservability"] {
	if (decision === "approved") return "awaiting_facility_outcome";
	if (decision === "rejected") return "structurally_unobserved";
	return "not_applicable";
}

export function assessRejectedBorrowerOutcomeAvailability(
	decisions: Array<Pick<ShadowActualDecision, "decision">>,
) {
	const approvedDecisionCount = decisions.filter(
		(decision) => decision.decision === "approved",
	).length;
	const rejectedDecisionCount = decisions.filter(
		(decision) => decision.decision === "rejected",
	).length;
	const reviewDecisionCount = decisions.filter(
		(decision) => decision.decision === "review",
	).length;
	const rejectionSelectionBiasRate =
		decisions.length === 0
			? 0
			: round(rejectedDecisionCount / decisions.length);
	return {
		approvedDecisionCount,
		rejectedDecisionCount,
		reviewDecisionCount,
		rejectionSelectionBiasRate,
		structurallyUnobservedOutcomeCount: rejectedDecisionCount,
		rejectedOutcomeImputation: "prohibited" as const,
		selectionBiasReady: rejectedDecisionCount === 0,
	};
}

export type ShadowLoanLink = {
	linkId: string;
	decisionId: string;
	recommendationId: string;
	proposalId: string;
	loanId: string;
	linkedAt: string;
	previousLinkHash: string | null;
	linkHash: string;
};

export type ShadowEconomicOutcome = {
	outcomeId: string;
	organizationId: string;
	facilityId: string;
	loanId: string;
	recommendationId: string;
	decisionId: string;
	stage: "provisional" | "final";
	loanStatus: Loan["status"];
	principalCents: number;
	repaidPrincipalCents: number;
	recoveredCents: number;
	creditLossCents: number;
	realizedInterestCents: number;
	realizedFeeCents: number;
	expenseCents: number;
	cashInflowsCents: number;
	cashOutflowsCents: number;
	netEconomicCents: number;
	reward: number;
	observedAt: string;
	finalizedAt?: string;
	cashFlowHash: string;
	previousOutcomeHash: string | null;
	outcomeHash: string;
};

export type ShadowModel = {
	modelId: string;
	organizationId: string;
	name: string;
	version: string;
	algorithm: typeof SHADOW_ALGORITHM;
	artifactHash: string;
	artifact: ShadowModelArtifact;
	trainingDataHash: string;
	evaluationReportHash: string;
	featureSchemaVersion: typeof SHADOW_FEATURE_SCHEMA_VERSION;
	deploymentScope: "shadow_only";
	status: "draft" | "approved" | "promoted" | "retired";
	createdBy: string;
	approvedBy?: string;
	promotedBy?: string;
	createdAt: string;
	approvedAt?: string;
	promotedAt?: string;
};

type LearningState = {
	modelId: string;
	contextBucket: string;
	armKey: string;
	count: number;
	meanReward: number;
	updatedAt: string;
};

type ShadowModelAction = {
	actionId: string;
	organizationId: string;
	modelId: string;
	action: "registered" | "approved" | "promoted" | "retired";
	status: ShadowModel["status"];
	actorRef: string;
	artifactHash: string;
	createdAt: string;
	previousActionHash: string | null;
	actionHash: string;
};

type ShadowDb = {
	contexts: ShadowContextSnapshot[];
	recommendations: ShadowRecommendation[];
	actualDecisions: ShadowActualDecision[];
	loanLinks: ShadowLoanLink[];
	outcomes: ShadowEconomicOutcome[];
	models: ShadowModel[];
	modelActions: ShadowModelAction[];
	learning: LearningState[];
	fairnessAssignments: Array<{
		organizationId: string;
		borrowerRefHash: string;
		dimension: string;
		cohortHash: string;
		createdAt: string;
	}>;
};

const EMPTY_DB: ShadowDb = {
	contexts: [],
	recommendations: [],
	actualDecisions: [],
	loanLinks: [],
	outcomes: [],
	models: [],
	modelActions: [],
	learning: [],
	fairnessAssignments: [],
};

const SYSTEM_MODEL: ShadowModel = {
	modelId: "shadow_model_baseline_v1",
	organizationId: "system",
	name: "Custody credit shadow baseline",
	version: "1.0.0",
	algorithm: SHADOW_ALGORITHM,
	artifactHash: "sha256:system-shadow-baseline-v1",
	artifact: {
		algorithm: SHADOW_ALGORITHM,
		featureSchemaVersion: SHADOW_FEATURE_SCHEMA_VERSION,
		temperature: 0.12,
		explorationScale: 0.05,
		aprUtilityWeight: 0.08,
		riskPenaltyScale: 1,
		durationPenalty: 0.04,
		manualReviewPenalty: 0.025,
	},
	trainingDataHash: "sha256:system-baseline-no-training-data",
	evaluationReportHash: "sha256:system-baseline-rules-only",
	featureSchemaVersion: SHADOW_FEATURE_SCHEMA_VERSION,
	deploymentScope: "shadow_only",
	status: "promoted",
	createdBy: "system:model-authority",
	approvedBy: "system:risk-authority",
	promotedBy: "system:model-risk-authority",
	createdAt: "2026-07-10T00:00:00.000Z",
	approvedAt: "2026-07-10T00:00:00.000Z",
	promotedAt: "2026-07-10T00:00:00.000Z",
};

export class CreditShadowConflictError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "CreditShadowConflictError";
	}
}

function file(): string {
	return process.env.CREDIT_SHADOW_FILE ?? "./data/credit-shadow.json";
}

function readDb(): ShadowDb {
	const db = readJsonFile<ShadowDb>(file(), EMPTY_DB);
	return {
		contexts: db.contexts ?? [],
		recommendations: db.recommendations ?? [],
		actualDecisions: db.actualDecisions ?? [],
		loanLinks: db.loanLinks ?? [],
		outcomes: db.outcomes ?? [],
		models: (db.models ?? []).map((model) => ({
			...model,
			organizationId: model.organizationId ?? "legacy",
			artifact: model.artifact ?? SYSTEM_MODEL.artifact,
			deploymentScope: "shadow_only",
		})),
		modelActions: db.modelActions ?? [],
		learning: db.learning ?? [],
		fairnessAssignments: db.fairnessAssignments ?? [],
	};
}

function stable(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
	if (value && typeof value === "object") {
		const object = value as Record<string, unknown>;
		return `{${Object.keys(object)
			.filter((key) => object[key] !== undefined)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${stable(object[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

function hash(value: unknown): string {
	return createHash("sha256").update(stable(value)).digest("hex");
}

function clamp(value: number, min: number, max: number): number {
	return Math.max(min, Math.min(max, value));
}

function round(value: number, digits = 6): number {
	const scale = 10 ** digits;
	return Math.round(value * scale) / scale;
}

function appendModelAction(
	db: ShadowDb,
	model: ShadowModel,
	action: ShadowModelAction["action"],
	actorRef: string,
): void {
	const base = {
		actionId: `shadow_model_action_${randomUUID()}`,
		organizationId: model.organizationId,
		modelId: model.modelId,
		action,
		status: model.status,
		actorRef,
		artifactHash: model.artifactHash,
		createdAt: new Date().toISOString(),
		previousActionHash: db.modelActions.at(-1)?.actionHash ?? null,
	};
	db.modelActions.push({ ...base, actionHash: hash(base) });
}

function promotedModel(db: ShadowDb, organizationId: string): ShadowModel {
	return (
		db.models.find(
			(model) =>
				model.organizationId === organizationId && model.status === "promoted",
		) ?? SYSTEM_MODEL
	);
}

export function listShadowModels(organizationId?: string): ShadowModel[] {
	const models = readDb().models.filter(
		(model) => !organizationId || model.organizationId === organizationId,
	);
	return [
		...(models.some((model) => model.status === "promoted")
			? [{ ...SYSTEM_MODEL, status: "retired" as const }]
			: [SYSTEM_MODEL]),
		...models,
	].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function listShadowContexts(
	limit = 100,
	organizationId?: string,
): ShadowContextSnapshot[] {
	const safeLimit = Number.isFinite(limit)
		? Math.max(1, Math.min(500, Math.floor(limit)))
		: 100;
	return readDb()
		.contexts.filter(
			(context) => !organizationId || context.organizationId === organizationId,
		)
		.sort((a, b) => b.capturedAt.localeCompare(a.capturedAt))
		.slice(0, safeLimit);
}

export function getShadowRecommendation(
	recommendationId: string,
): ShadowRecommendation | null {
	return (
		readDb().recommendations.find(
			(recommendation) => recommendation.recommendationId === recommendationId,
		) ?? null
	);
}

export async function registerShadowModel(input: {
	organizationId: string;
	name: string;
	version: string;
	artifactHash: string;
	artifact: ShadowModelArtifact;
	trainingDataHash: string;
	evaluationReportHash: string;
	createdBy: string;
}): Promise<ShadowModel> {
	if (
		input.artifact.algorithm !== SHADOW_ALGORITHM ||
		input.artifact.featureSchemaVersion !== SHADOW_FEATURE_SCHEMA_VERSION ||
		!Number.isFinite(input.artifact.temperature) ||
		input.artifact.temperature < 0.02 ||
		input.artifact.temperature > 1 ||
		[
			input.artifact.explorationScale,
			input.artifact.aprUtilityWeight,
			input.artifact.riskPenaltyScale,
			input.artifact.durationPenalty,
			input.artifact.manualReviewPenalty,
		].some((value) => !Number.isFinite(value) || value < 0 || value > 2)
	)
		throw new CreditShadowConflictError("Invalid shadow model artifact");
	if (input.artifactHash !== `sha256:${hash(input.artifact)}`)
		throw new CreditShadowConflictError(
			"Shadow model artifact hash does not match the executable artifact",
		);
	return withFileLock(file(), () => {
		const db = readDb();
		if (!shadowOperationalChainsValid(db) || !verifyShadowContextChain())
			throw new CreditShadowConflictError(
				"Shadow model and decision audit-chain integrity failed",
			);
		if (
			db.models.some(
				(model) =>
					model.organizationId === input.organizationId &&
					model.version === input.version,
			)
		)
			throw new CreditShadowConflictError(
				"Shadow model version already exists",
			);
		const model: ShadowModel = {
			...input,
			modelId: `shadow_model_${randomUUID()}`,
			algorithm: SHADOW_ALGORITHM,
			featureSchemaVersion: SHADOW_FEATURE_SCHEMA_VERSION,
			deploymentScope: "shadow_only",
			status: "draft",
			createdAt: new Date().toISOString(),
		};
		db.models.push(model);
		appendModelAction(db, model, "registered", input.createdBy);
		writeJsonFileAtomic(file(), db);
		return model;
	});
}

export async function approveShadowModel(
	modelId: string,
	actorRef: string,
): Promise<ShadowModel> {
	return withFileLock(file(), () => {
		const db = readDb();
		if (!shadowOperationalChainsValid(db) || !verifyShadowContextChain())
			throw new CreditShadowConflictError(
				"Shadow model and decision audit-chain integrity failed",
			);
		const model = db.models.find((candidate) => candidate.modelId === modelId);
		if (!model) throw new CreditShadowConflictError("Shadow model not found");
		if (model.status !== "draft")
			throw new CreditShadowConflictError("Only a draft model can be approved");
		if (model.createdBy === actorRef)
			throw new CreditShadowConflictError("Model creator cannot approve it");
		if (
			!/^sha256:[a-f0-9]{64}$/.test(model.trainingDataHash) ||
			!/^sha256:[a-f0-9]{64}$/.test(model.evaluationReportHash)
		)
			throw new CreditShadowConflictError(
				"Model approval requires immutable training-data and evaluation-report hashes",
			);
		model.status = "approved";
		model.approvedBy = actorRef;
		model.approvedAt = new Date().toISOString();
		appendModelAction(db, model, "approved", actorRef);
		writeJsonFileAtomic(file(), db);
		return model;
	});
}

export async function promoteShadowModel(
	modelId: string,
	actorRef: string,
): Promise<ShadowModel> {
	return withFileLock(file(), () => {
		const db = readDb();
		if (!shadowOperationalChainsValid(db))
			throw new CreditShadowConflictError(
				"Shadow model and decision audit-chain integrity failed",
			);
		const model = db.models.find((candidate) => candidate.modelId === modelId);
		if (!model) throw new CreditShadowConflictError("Shadow model not found");
		if (model.status !== "approved")
			throw new CreditShadowConflictError(
				"Only an approved model can be promoted",
			);
		if (model.createdBy === actorRef || model.approvedBy === actorRef)
			throw new CreditShadowConflictError(
				"Model promotion requires a third distinct authority",
			);
		const readiness = evaluateShadowPolicy(model.organizationId);
		if (!readiness.readyForControlledTrial)
			throw new CreditShadowConflictError(
				"Model promotion is blocked until OPE support, censoring, integrity, statistical, and fairness readiness gates pass",
			);
		for (const candidate of db.models) {
			if (
				candidate.organizationId === model.organizationId &&
				candidate.status === "promoted"
			) {
				candidate.status = "retired";
				appendModelAction(db, candidate, "retired", actorRef);
			}
		}
		model.status = "promoted";
		model.promotedBy = actorRef;
		model.promotedAt = new Date().toISOString();
		appendModelAction(db, model, "promoted", actorRef);
		writeJsonFileAtomic(file(), db);
		return model;
	});
}

function validateFairnessCohorts(
	db: ShadowDb,
	organizationId: string,
	borrowerRefHash: string,
	cohorts: FairnessCohort[],
): FairnessCohort[] {
	const secret = process.env.CREDIT_FAIRNESS_HMAC_KEY;
	if (cohorts.length > 0 && !secret && process.env.DEV_MODE !== "true")
		throw new CreditShadowConflictError(
			"CREDIT_FAIRNESS_HMAC_KEY is required for fairness cohort storage",
		);
	const seen = new Set<string>();
	return cohorts.map((cohort) => {
		if (!/^[a-z][a-z0-9_-]{1,39}$/i.test(cohort.dimension))
			throw new CreditShadowConflictError("Invalid fairness dimension");
		if (!/^[a-f0-9]{16,128}$/i.test(cohort.cohortHash))
			throw new CreditShadowConflictError(
				"Fairness cohorts must use one-way cohort hashes",
			);
		if (seen.has(cohort.dimension))
			throw new CreditShadowConflictError(
				"Only one fairness cohort per dimension is allowed",
			);
		seen.add(cohort.dimension);
		const cohortHash = createHmac(
			"sha256",
			secret ?? "development-only-fairness-key",
		)
			.update(`${organizationId}:${cohort.dimension}:${cohort.cohortHash}`)
			.digest("hex");
		const existing = db.fairnessAssignments.find(
			(assignment) =>
				assignment.organizationId === organizationId &&
				assignment.borrowerRefHash === borrowerRefHash &&
				assignment.dimension === cohort.dimension,
		);
		if (existing && existing.cohortHash !== cohortHash)
			throw new CreditShadowConflictError(
				"A borrower's fairness cohort assignment is immutable",
			);
		if (!existing)
			db.fairnessAssignments.push({
				organizationId,
				borrowerRefHash,
				dimension: cohort.dimension,
				cohortHash,
				createdAt: new Date().toISOString(),
			});
		return { dimension: cohort.dimension, cohortHash };
	});
}

function captureContext(
	db: ShadowDb,
	proposalId: string,
	fairnessCohorts: FairnessCohort[],
): ShadowContextSnapshot {
	const proposal = getCreditProposal(proposalId);
	if (!proposal)
		throw new CreditShadowConflictError("Credit proposal not found");
	if (proposal.status !== "approved")
		throw new CreditShadowConflictError(
			"Shadow optimization requires a finalized committee-approved credit envelope",
		);
	const passport = getAssetPassport(proposal.assetId);
	if (!passport)
		throw new CreditShadowConflictError("Asset passport not found");
	const eligibility = getEligibility(proposal.assetId);
	if (!eligibility.valuation)
		throw new CreditShadowConflictError(
			"Shadow offers require a valid signed valuation",
		);
	const policy = getActiveCustodyPolicy(
		passport.asset.assetClass,
		passport.asset.jurisdiction,
		passport.asset.organizationId,
	);
	const profile =
		proposal.borrowerAgentId === undefined
			? null
			: getCreditProfile(proposal.borrowerAgentId);
	const previousSnapshotHash = db.contexts.at(-1)?.snapshotHash ?? null;
	const securityDecision: ShadowContextSnapshot["securityDecision"] =
		proposal.securityAssessment?.decision ??
		(proposal.borrowerType === "agent" ? "review" : "not_applicable");
	const borrowerRefHash = derivePairwiseSubjectReference({
		organizationId: proposal.organizationId,
		context: "credit_shadow_underwriting",
		subjectId: proposal.borrowerRef,
	});
	const base = {
		snapshotId: `shadow_ctx_${randomUUID()}`,
		proposalId,
		assetId: proposal.assetId,
		organizationId: proposal.organizationId,
		borrowerRefHash,
		borrowerType: proposal.borrowerType,
		borrowerAgentId: proposal.borrowerAgentId,
		assetClass: passport.asset.assetClass,
		jurisdiction: passport.asset.jurisdiction,
		assetState: passport.state,
		policyId: policy.policyId,
		policyVersion: policy.version,
		requestedPrincipalCents: proposal.requestedPrincipalCents,
		requestedDurationDays: proposal.durationDays,
		marketValueCents: eligibility.valuation.marketValueCents,
		netLiquidationValueCents: eligibility.valuation.netLiquidationValueCents,
		maximumPrincipalCents: eligibility.valuation.maximumPrincipalCents,
		financialScore: profile?.financialScore ?? null,
		financialRiskTier: profile?.riskTier ?? ("unrated" as const),
		creditConfidence: profile?.confidence ?? 0,
		securityDecision,
		securityScore: proposal.securityAssessment?.directSecurityScore ?? null,
		unresolvedSecurityBlocks:
			proposal.securityAssessment?.unresolvedSecurityBlocks ?? 0,
		evidenceComplete:
			eligibility.eligible &&
			passport.state === "PLEDGED" &&
			eligibility.reasonCodes.length === 0,
		fairnessCohorts: validateFairnessCohorts(
			db,
			proposal.organizationId,
			borrowerRefHash,
			fairnessCohorts,
		),
		capturedAt: new Date().toISOString(),
		previousSnapshotHash,
	};
	return { ...base, snapshotHash: hash(base) };
}

function contextBucket(snapshot: ShadowContextSnapshot): string {
	return [
		SHADOW_FEATURE_SCHEMA_VERSION,
		snapshot.policyId,
		snapshot.policyVersion,
		snapshot.assetClass,
		snapshot.jurisdiction,
		snapshot.financialRiskTier,
		snapshot.securityDecision,
	].join(":");
}

function candidateOffers(snapshot: ShadowContextSnapshot) {
	const proposal = getCreditProposal(snapshot.proposalId);
	if (!proposal || proposal.status !== "approved")
		throw new CreditShadowConflictError(
			"Candidate offers must come from a finalized committee approval",
		);
	const policy = getActiveCustodyPolicy(
		snapshot.assetClass,
		snapshot.jurisdiction,
		snapshot.organizationId,
	);
	const principalCap = Math.min(
		snapshot.requestedPrincipalCents,
		snapshot.maximumPrincipalCents,
		policy.maxPrincipalCents,
	);
	if (principalCap <= 0)
		throw new CreditShadowConflictError(
			"No policy-safe principal is available",
		);
	const minAprBps = policy.minAprBps ?? 1_200;
	const maxAprBps = policy.maxAprBps ?? 2_400;
	const risky = ["unrated", "elevated", "high"].includes(
		snapshot.financialRiskTier,
	);
	if (
		proposal.requestedPrincipalCents !== principalCap ||
		proposal.durationDays > policy.maxDurationDays ||
		proposal.aprBps < minAprBps ||
		proposal.aprBps > maxAprBps
	)
		throw new CreditShadowConflictError(
			"Committee-approved terms no longer satisfy current collateral and policy limits",
		);
	const supplementalEvidence =
		risky || snapshot.securityDecision === "review"
			? ("enhanced" as const)
			: ("standard" as const);
	const manualReview =
		["unrated", "elevated", "high"].includes(snapshot.financialRiskTier) ||
		snapshot.securityDecision === "review";
	const ltvBps = Math.floor(
		(proposal.requestedPrincipalCents * 10_000) /
			snapshot.netLiquidationValueCents,
	);
	const armKey = [
		`p100`,
		`d${proposal.durationDays}`,
		`a${proposal.aprBps}`,
		`e${supplementalEvidence === "enhanced" ? 1 : 0}`,
	].join(":");
	return [
		{
			offerId: `shadow_offer_${hash(`${snapshot.snapshotId}:${armKey}`).slice(0, 24)}`,
			armKey,
			principalCents: proposal.requestedPrincipalCents,
			durationDays: proposal.durationDays,
			aprBps: proposal.aprBps,
			ltvBps,
			supplementalEvidence,
			manualReview,
			policyAssertions: [
				`committee-proposal:${proposal.proposalId}`,
				`principal<=${principalCap}`,
				`duration<=${policy.maxDurationDays}`,
				`ltv<=${policy.advanceRateBps}`,
				`apr:${minAprBps}-${maxAprBps}`,
			],
		},
	];
}

function scoreCandidates(
	db: ShadowDb,
	model: ShadowModel,
	snapshot: ShadowContextSnapshot,
	candidates: ReturnType<typeof candidateOffers>,
): ShadowCandidateOffer[] {
	const bucket = contextBucket(snapshot);
	const states = db.learning.filter(
		(state) =>
			state.modelId === model.modelId && state.contextBucket === bucket,
	);
	const total = states.reduce((sum, state) => sum + state.count, 0);
	const riskPenalty = {
		unrated: 0.18,
		low: 0.02,
		moderate: 0.06,
		elevated: 0.12,
		high: 0.2,
	}[snapshot.financialRiskTier];
	const utilities = candidates.map((candidate) => {
		const state = states.find((item) => item.armKey === candidate.armKey);
		const learned = state?.meanReward ?? 0.5;
		const exploration = Math.sqrt(
			(2 * Math.log(total + 2)) / ((state?.count ?? 0) + 1),
		);
		const policy = getActiveCustodyPolicy(
			snapshot.assetClass,
			snapshot.jurisdiction,
			snapshot.organizationId,
		);
		const exposure = candidate.ltvBps / Math.max(1, policy.advanceRateBps);
		const duration =
			candidate.durationDays / Math.max(1, policy.maxDurationDays);
		return clamp(
			learned +
				Math.min(0.12, exploration * model.artifact.explorationScale) +
				(candidate.aprBps / 10_000) * model.artifact.aprUtilityWeight -
				riskPenalty * exposure * model.artifact.riskPenaltyScale -
				model.artifact.durationPenalty * duration -
				(candidate.manualReview ? model.artifact.manualReviewPenalty : 0),
			0.01,
			0.99,
		);
	});
	const temperature = model.artifact.temperature;
	const maxUtility = Math.max(...utilities);
	const weights = utilities.map((utility) =>
		Math.exp((utility - maxUtility) / temperature),
	);
	const totalWeight = weights.reduce((sum, weight) => sum + weight, 0);
	return candidates.map((candidate, index) => ({
		...candidate,
		predictedUtility: round(utilities[index]),
		selectionProbability: round(weights[index] / totalWeight),
	}));
}

function deterministicChoice(
	snapshotHash: string,
	candidates: ShadowCandidateOffer[],
): ShadowCandidateOffer {
	const point =
		Number.parseInt(snapshotHash.slice(0, 13), 16) / 0x1fffffffffffff;
	let cumulative = 0;
	for (const candidate of candidates) {
		cumulative += candidate.selectionProbability;
		if (point <= cumulative) return candidate;
	}
	return candidates.at(-1) as ShadowCandidateOffer;
}

export async function createShadowRecommendation(input: {
	proposalId: string;
	fairnessCohorts?: FairnessCohort[];
}): Promise<{
	context: ShadowContextSnapshot;
	recommendation: ShadowRecommendation;
}> {
	return withFileLock(file(), () => {
		const db = readDb();
		if (!shadowOperationalChainsValid(db) || !verifyShadowContextChain())
			throw new CreditShadowConflictError(
				"Shadow recommendation audit-chain integrity failed",
			);
		const context = captureContext(
			db,
			input.proposalId,
			input.fairnessCohorts ?? [],
		);
		if (context.securityDecision === "block")
			throw new CreditShadowConflictError(
				"Security-blocked borrowers cannot receive shadow offers",
			);
		if (!context.evidenceComplete)
			throw new CreditShadowConflictError(
				"Shadow offers require complete custody, entitlement, legal, valuation, and compliance evidence",
			);
		const proposal = getCreditProposal(input.proposalId);
		if (!proposal)
			throw new CreditShadowConflictError("Credit proposal not found");
		const model = promotedModel(db, proposal.organizationId);
		const candidates = scoreCandidates(
			db,
			model,
			context,
			candidateOffers(context),
		);
		const decisionFeatureHash = hash({
			modelId: model.modelId,
			assetClass: context.assetClass,
			jurisdiction: context.jurisdiction,
			policyId: context.policyId,
			requestedPrincipalCents: context.requestedPrincipalCents,
			requestedDurationDays: context.requestedDurationDays,
			marketValueCents: context.marketValueCents,
			netLiquidationValueCents: context.netLiquidationValueCents,
			maximumPrincipalCents: context.maximumPrincipalCents,
			financialScore: context.financialScore,
			financialRiskTier: context.financialRiskTier,
			creditConfidence: context.creditConfidence,
			securityDecision: context.securityDecision,
			securityScore: context.securityScore,
			unresolvedSecurityBlocks: context.unresolvedSecurityBlocks,
		});
		const selected = deterministicChoice(
			hash(`${context.snapshotId}:${decisionFeatureHash}`),
			candidates,
		);
		const bucketObservations = db.learning
			.filter(
				(state) =>
					state.modelId === model.modelId &&
					state.contextBucket === contextBucket(context),
			)
			.reduce((sum, state) => sum + state.count, 0);
		const recommendationBase = {
			recommendationId: `shadow_rec_${randomUUID()}`,
			mode: "shadow" as const,
			fundingAuthority: "none" as const,
			snapshotId: context.snapshotId,
			proposalId: input.proposalId,
			modelId: model.modelId,
			modelVersion: model.version,
			decisionFeatureHash,
			candidates,
			recommendedOfferId: selected.offerId,
			recommendationProbability: selected.selectionProbability,
			confidence: round(
				clamp(
					0.3 +
						Math.log1p(bucketObservations) / 10 +
						context.creditConfidence * 0.2,
					0.3,
					0.95,
				),
			),
			explanations: [
				`All ${candidates.length} candidates satisfy policy ${context.policyVersion}`,
				`Context bucket ${contextBucket(context)} has ${bucketObservations} terminal outcomes`,
				context.financialRiskTier === "unrated"
					? "No verified credit history; uncertainty remains high"
					: `Verified financial tier is ${context.financialRiskTier}`,
				"Fairness cohorts are excluded from recommendation features",
				"Shadow output has no funding authority",
			],
			createdAt: new Date().toISOString(),
			previousRecommendationHash:
				db.recommendations.at(-1)?.recommendationHash ?? null,
		};
		const recommendation: ShadowRecommendation = {
			...recommendationBase,
			recommendationHash: hash(recommendationBase),
		};
		db.contexts.push(context);
		db.recommendations.push(recommendation);
		writeJsonFileAtomic(file(), db);
		return { context, recommendation };
	});
}

export async function recordShadowActualDecision(
	recommendationId: string,
	input: {
		decision: "approved" | "rejected" | "review";
		selectedOfferId?: string;
		source: "committee" | "rules" | "manual";
		decidedBy: string;
		reasonCodes?: string[];
	},
): Promise<ShadowActualDecision> {
	return withFileLock(file(), () => {
		const db = readDb();
		if (!shadowOperationalChainsValid(db) || !verifyShadowContextChain())
			throw new CreditShadowConflictError(
				"Shadow decision audit-chain integrity failed",
			);
		const recommendation = db.recommendations.find(
			(candidate) => candidate.recommendationId === recommendationId,
		);
		if (!recommendation)
			throw new CreditShadowConflictError("Shadow recommendation not found");
		const proposal = getCreditProposal(recommendation.proposalId);
		if (
			input.source === "committee" &&
			((input.decision === "approved" && proposal?.status !== "approved") ||
				(input.decision === "rejected" && proposal?.status !== "rejected"))
		)
			throw new CreditShadowConflictError(
				"Committee observation must match the finalized proposal status",
			);
		if (
			db.actualDecisions.some(
				(decision) => decision.recommendationId === recommendationId,
			)
		)
			throw new CreditShadowConflictError(
				"Actual decision is already immutable for this recommendation",
			);
		if (input.decision === "approved" && !input.selectedOfferId)
			throw new CreditShadowConflictError(
				"Approved decisions require the selected offer",
			);
		if (input.decision !== "approved" && input.selectedOfferId)
			throw new CreditShadowConflictError(
				"Rejected or review decisions cannot carry approved offer terms",
			);
		if (
			input.selectedOfferId &&
			!recommendation.candidates.some(
				(candidate) => candidate.offerId === input.selectedOfferId,
			)
		)
			throw new CreditShadowConflictError(
				"Actual offer is outside the policy-approved candidate set",
			);
		const decisionBase = {
			decisionId: `shadow_decision_${randomUUID()}`,
			recommendationId,
			proposalId: recommendation.proposalId,
			decision: input.decision,
			outcomeObservability: shadowOutcomeObservability(input.decision),
			selectedOfferId: input.selectedOfferId,
			behaviorProbability: null,
			propensitySource: "unavailable" as const,
			opeEligible: false,
			source: input.source,
			decidedBy: input.decidedBy,
			reasonCodes: input.reasonCodes ?? [],
			decidedAt: new Date().toISOString(),
			previousDecisionHash: db.actualDecisions.at(-1)?.decisionHash ?? null,
		};
		const decision: ShadowActualDecision = {
			...decisionBase,
			decisionHash: hash(decisionBase),
		};
		db.actualDecisions.push(decision);
		writeJsonFileAtomic(file(), db);
		return decision;
	});
}

export async function linkFundedLoanToShadow(
	proposalId: string,
	loan: Loan,
): Promise<ShadowLoanLink | null> {
	return withFileLock(file(), () => {
		const db = readDb();
		if (!shadowOperationalChainsValid(db))
			throw new CreditShadowConflictError(
				"Shadow loan-link audit-chain integrity failed",
			);
		if (db.loanLinks.some((link) => link.loanId === loan.loanId))
			return db.loanLinks.find((link) => link.loanId === loan.loanId) ?? null;
		const match = db.actualDecisions
			.filter(
				(decision) =>
					decision.proposalId === proposalId &&
					decision.decision === "approved",
			)
			.flatMap((decision) => {
				const recommendation = db.recommendations.find(
					(item) => item.recommendationId === decision.recommendationId,
				);
				const selectedOffer = recommendation?.candidates.find(
					(candidate) => candidate.offerId === decision.selectedOfferId,
				);
				return recommendation &&
					selectedOffer &&
					selectedOffer.principalCents === loan.principalCents &&
					selectedOffer.durationDays === loan.durationDays &&
					selectedOffer.aprBps === loan.aprBps
					? [{ decision, recommendation, selectedOffer }]
					: [];
			})
			.sort((a, b) =>
				b.decision.decidedAt.localeCompare(a.decision.decidedAt),
			)[0];
		if (!match) return null;
		const { decision, recommendation } = match;
		const linkBase = {
			linkId: `shadow_link_${randomUUID()}`,
			decisionId: decision.decisionId,
			recommendationId: recommendation.recommendationId,
			proposalId,
			loanId: loan.loanId,
			linkedAt: new Date().toISOString(),
			previousLinkHash: db.loanLinks.at(-1)?.linkHash ?? null,
		};
		const link: ShadowLoanLink = {
			...linkBase,
			linkHash: hash(linkBase),
		};
		db.loanLinks.push(link);
		writeJsonFileAtomic(file(), db);
		return link;
	});
}

export async function recordShadowLoanOutcome(
	loan: Loan,
): Promise<ShadowEconomicOutcome | null> {
	return withFileLock(file(), () => {
		const db = readDb();
		if (
			!shadowOperationalChainsValid(db) ||
			!verifyShadowContextChain() ||
			!verifyShadowOutcomeChain()
		)
			throw new CreditShadowConflictError(
				"Shadow outcome audit-chain integrity failed",
			);
		const link = db.loanLinks.find(
			(candidate) => candidate.loanId === loan.loanId,
		);
		if (!link) return null;
		const prior = db.outcomes
			.filter((outcome) => outcome.loanId === loan.loanId)
			.at(-1);
		const immutableFinal = db.outcomes.find(
			(outcome) => outcome.loanId === loan.loanId && outcome.stage === "final",
		);
		if (immutableFinal) return immutableFinal;
		if (
			prior?.loanStatus === loan.status &&
			prior.recoveredCents === loan.recoveredCents &&
			prior.repaidPrincipalCents ===
				loan.principalCents -
					loan.remainingPrincipalCents -
					loan.defaultedPrincipalCents &&
			prior.realizedInterestCents === loan.paidInterestCents &&
			prior.realizedFeeCents === loan.paidFeeCents &&
			prior.expenseCents === loan.expenseCents &&
			prior.creditLossCents === loan.realizedLossCents
		)
			return prior;
		const decision = db.actualDecisions.find(
			(candidate) => candidate.decisionId === link.decisionId,
		);
		const recommendation = db.recommendations.find(
			(candidate) => candidate.recommendationId === link.recommendationId,
		);
		const offer = recommendation?.candidates.find(
			(candidate) => candidate.offerId === decision?.selectedOfferId,
		);
		if (!decision || !recommendation || !offer) return null;
		const repaidPrincipalCents = Math.max(
			0,
			loan.principalCents -
				loan.remainingPrincipalCents -
				loan.defaultedPrincipalCents,
		);
		const creditLossCents = Math.max(
			0,
			loan.principalCents -
				repaidPrincipalCents -
				loan.recoveredCents +
				loan.expenseCents,
		);
		const realizedInterestCents = loan.paidInterestCents;
		const realizedFeeCents = loan.paidFeeCents;
		const cashInflowsCents =
			repaidPrincipalCents +
			loan.recoveredCents +
			realizedInterestCents +
			realizedFeeCents;
		const cashOutflowsCents = loan.principalCents + loan.expenseCents;
		const netEconomicCents = cashInflowsCents - cashOutflowsCents;
		const reward = round(
			clamp(
				0.5 + netEconomicCents / Math.max(1, loan.principalCents) / 2,
				0,
				1,
			),
		);
		const writtenOffCutoffReached =
			loan.status === "written_off" &&
			Boolean(
				loan.recoveryCutoffAt &&
					Date.now() >= Date.parse(loan.recoveryCutoffAt),
			);
		const stage =
			["repaid", "recovered"].includes(loan.status) || writtenOffCutoffReached
				? ("final" as const)
				: ("provisional" as const);
		const observedAt = new Date().toISOString();
		const cashFlowHash = hash({
			facilityId: loan.loanId,
			currency: loan.currency,
			principalCents: loan.principalCents,
			repaidPrincipalCents,
			recoveredCents: loan.recoveredCents,
			realizedInterestCents,
			realizedFeeCents,
			expenseCents: loan.expenseCents,
			cashInflowsCents,
			cashOutflowsCents,
		});
		const previousOutcomeHash = db.outcomes.at(-1)?.outcomeHash ?? null;
		const outcomeBase = {
			outcomeId: `shadow_outcome_${randomUUID()}`,
			organizationId: loan.organizationId,
			facilityId: loan.loanId,
			loanId: loan.loanId,
			recommendationId: recommendation.recommendationId,
			decisionId: decision.decisionId,
			stage,
			loanStatus: loan.status,
			principalCents: loan.principalCents,
			repaidPrincipalCents,
			recoveredCents: loan.recoveredCents,
			creditLossCents,
			realizedInterestCents,
			realizedFeeCents,
			expenseCents: loan.expenseCents,
			cashInflowsCents,
			cashOutflowsCents,
			netEconomicCents,
			reward,
			observedAt,
			finalizedAt: stage === "final" ? observedAt : undefined,
			cashFlowHash,
			previousOutcomeHash,
		};
		const outcome: ShadowEconomicOutcome = {
			...outcomeBase,
			outcomeHash: hash(outcomeBase),
		};
		db.outcomes.push(outcome);
		if (
			stage === "final" &&
			!db.outcomes.some(
				(candidate) =>
					candidate.loanId === loan.loanId &&
					candidate.stage === "final" &&
					candidate.outcomeId !== outcome.outcomeId,
			)
		) {
			const context = db.contexts.find(
				(candidate) => candidate.snapshotId === recommendation.snapshotId,
			);
			if (context) {
				const bucket = contextBucket(context);
				let state = db.learning.find(
					(candidate) =>
						candidate.modelId === recommendation.modelId &&
						candidate.contextBucket === bucket &&
						candidate.armKey === offer.armKey,
				);
				if (!state) {
					state = {
						modelId: recommendation.modelId,
						contextBucket: bucket,
						armKey: offer.armKey,
						count: 0,
						meanReward: 0,
						updatedAt: outcome.observedAt,
					};
					db.learning.push(state);
				}
				state.meanReward = round(
					state.meanReward + (reward - state.meanReward) / (state.count + 1),
				);
				state.count += 1;
				state.updatedAt = outcome.observedAt;
			}
		}
		writeJsonFileAtomic(file(), db);
		return outcome;
	});
}

/**
 * One logged bandit observation per final economic outcome: the full context,
 * the policy-approved candidate set, the offer actually chosen, the behavior
 * policy's propensity for that choice, and the realized reward.  This is the
 * input contract for off-policy evaluation (credit-ope.ts).
 */
export type ShadowObservation = {
	context: ShadowContextSnapshot;
	candidates: ShadowCandidateOffer[];
	chosen: ShadowCandidateOffer;
	behaviorProbability: number;
	reward: number;
	observedAt: string;
};

export function getShadowObservations(
	organizationId?: string,
): ShadowObservation[] {
	const db = readDb();
	return db.outcomes
		.filter((outcome) => outcome.stage === "final")
		.flatMap((outcome) => {
			const decision = db.actualDecisions.find(
				(item) => item.decisionId === outcome.decisionId,
			);
			const recommendation = db.recommendations.find(
				(item) => item.recommendationId === outcome.recommendationId,
			);
			const chosen = recommendation?.candidates.find(
				(candidate) => candidate.offerId === decision?.selectedOfferId,
			);
			const context = db.contexts.find(
				(candidate) => candidate.snapshotId === recommendation?.snapshotId,
			);
			return decision &&
				recommendation &&
				chosen &&
				context &&
				decision.opeEligible === true &&
				typeof decision.behaviorProbability === "number" &&
				(!organizationId || context.organizationId === organizationId)
				? [
						{
							context,
							candidates: recommendation.candidates,
							chosen,
							behaviorProbability: decision.behaviorProbability,
							reward: outcome.reward,
							observedAt: outcome.observedAt,
						},
					]
				: [];
		})
		.sort((a, b) => a.observedAt.localeCompare(b.observedAt));
}

export function verifyShadowOutcomeChain(): boolean {
	const outcomes = readDb().outcomes;
	return outcomes.every((outcome, index) => {
		const { outcomeHash, ...base } = outcome;
		return (
			outcomeHash === hash(base) &&
			base.previousOutcomeHash ===
				(index === 0 ? null : outcomes[index - 1].outcomeHash)
		);
	});
}

function shadowOperationalChainsValid(db: ShadowDb): boolean {
	const recommendationsValid = db.recommendations.every(
		(recommendation, index) => {
			const { recommendationHash, ...base } = recommendation;
			return (
				recommendationHash === hash(base) &&
				base.previousRecommendationHash ===
					(index === 0
						? null
						: db.recommendations[index - 1].recommendationHash)
			);
		},
	);
	const decisionsValid = db.actualDecisions.every((decision, index) => {
		const { decisionHash, ...base } = decision;
		return (
			decisionHash === hash(base) &&
			base.previousDecisionHash ===
				(index === 0 ? null : db.actualDecisions[index - 1].decisionHash)
		);
	});
	const linksValid = db.loanLinks.every((link, index) => {
		const { linkHash, ...base } = link;
		return (
			linkHash === hash(base) &&
			base.previousLinkHash ===
				(index === 0 ? null : db.loanLinks[index - 1].linkHash)
		);
	});
	const modelActionsValid = db.modelActions.every((action, index) => {
		const { actionHash, ...base } = action;
		return (
			actionHash === hash(base) &&
			base.previousActionHash ===
				(index === 0 ? null : db.modelActions[index - 1].actionHash)
		);
	});
	const modelStateValid = db.models.every((model) => {
		const actions = db.modelActions.filter(
			(action) => action.modelId === model.modelId,
		);
		return (
			actions.some((action) => action.action === "registered") &&
			actions.at(-1)?.status === model.status &&
			actions.every((action) => action.artifactHash === model.artifactHash)
		);
	});
	return (
		recommendationsValid &&
		decisionsValid &&
		linksValid &&
		modelActionsValid &&
		modelStateValid
	);
}

export function verifyShadowOperationalChains(): boolean {
	return shadowOperationalChainsValid(readDb());
}

export function evaluateShadowPolicy(organizationId?: string) {
	const db = readDb();
	const finalOutcomes = db.outcomes.filter((outcome) => {
		if (outcome.stage !== "final") return false;
		if (!organizationId) return true;
		const recommendation = db.recommendations.find(
			(candidate) => candidate.recommendationId === outcome.recommendationId,
		);
		const context = db.contexts.find(
			(candidate) => candidate.snapshotId === recommendation?.snapshotId,
		);
		return context?.organizationId === organizationId;
	});
	const observations = finalOutcomes.flatMap((outcome) => {
		const decision = db.actualDecisions.find(
			(item) => item.decisionId === outcome.decisionId,
		);
		const recommendation = db.recommendations.find(
			(item) => item.recommendationId === outcome.recommendationId,
		);
		const selected = recommendation?.candidates.find(
			(candidate) => candidate.offerId === decision?.selectedOfferId,
		);
		return decision && recommendation && selected
			? [{ outcome, decision, recommendation, selected }]
			: [];
	});
	const ope = evaluateCandidatePolicy(
		(_context, candidates) =>
			candidates.map((candidate) => candidate.selectionProbability),
		getShadowObservations(organizationId),
	);
	const scopedProposalIds = new Set(
		db.contexts
			.filter(
				(context) =>
					!organizationId || context.organizationId === organizationId,
			)
			.map((context) => context.proposalId),
	);
	const scopedRecommendationIds = new Set(
		db.recommendations
			.filter((recommendation) => {
				const context = db.contexts.find(
					(item) => item.snapshotId === recommendation.snapshotId,
				);
				return !organizationId || context?.organizationId === organizationId;
			})
			.map((recommendation) => recommendation.recommendationId),
	);
	const scopedDecisions = db.actualDecisions.filter((decision) =>
		scopedRecommendationIds.has(decision.recommendationId),
	);
	// A rejected applicant has no facility cash flow. Never fabricate or infer a
	// repayment reward for that counterfactual. Until an independently verified
	// follow-up design exists, rejection-bearing datasets fail the selection-bias
	// readiness gate and remain descriptive/shadow-only.
	const selectionBias =
		assessRejectedBorrowerOutcomeAvailability(scopedDecisions);
	const linkedLoanCount = new Set(
		db.loanLinks
			.filter((link) => scopedProposalIds.has(link.proposalId))
			.map((link) => link.loanId),
	).size;
	const terminalLoanCount = new Set(
		finalOutcomes.map((outcome) => outcome.loanId),
	).size;
	const censoringRate =
		linkedLoanCount === 0
			? 0
			: round((linkedLoanCount - terminalLoanCount) / linkedLoanCount);
	const contextChainValid = verifyShadowContextChain();
	const outcomeChainValid = verifyShadowOutcomeChain();
	const operationalChainsValid = verifyShadowOperationalChains();
	const fairnessFlags = getShadowFairnessReport(
		30,
		organizationId,
	).flaggedCohorts;
	return {
		method: "self-normalized-inverse-propensity",
		finalOutcomeCount: observations.length,
		actualMeanReward: ope.actualMeanReward,
		shadowEstimatedReward: ope.snips,
		agreementRate:
			observations.length === 0
				? null
				: round(
						observations.filter(
							(item) =>
								item.recommendation.recommendedOfferId ===
								item.decision.selectedOfferId,
						).length / observations.length,
					),
		effectiveSampleSize: ope.effectiveSampleSize,
		supportCoverage: ope.supportCoverage,
		censoringRate,
		...selectionBias,
		invalidObservationCount: ope.invalidObservationCount,
		ipsConfidenceInterval95: ope.ipsConfidenceInterval95,
		contextChainValid,
		outcomeChainValid,
		operationalChainsValid,
		fairnessFlags,
		readyForControlledTrial:
			ope.readyForControlledTrial &&
			censoringRate <= 0.2 &&
			selectionBias.selectionBiasReady &&
			contextChainValid &&
			outcomeChainValid &&
			operationalChainsValid &&
			fairnessFlags === 0,
		caveats: [
			...ope.caveats,
			...(censoringRate > 0.2
				? ["More than 20% of linked facilities lack terminal outcomes"]
				: []),
			...(!selectionBias.selectionBiasReady
				? [
						"Rejected applicants have structurally unobserved repayment outcomes; no counterfactual reward is imputed and selection-bias readiness remains blocked",
					]
				: []),
			...(!contextChainValid ? ["Shadow context chain integrity failed"] : []),
			...(!outcomeChainValid ? ["Shadow outcome chain integrity failed"] : []),
			...(!operationalChainsValid
				? [
						"Shadow recommendation, decision, or loan-link chain integrity failed",
					]
				: []),
			...(fairnessFlags > 0 ? ["Fairness review has unresolved flags"] : []),
		],
	};
}

function wilsonInterval(
	successes: number,
	total: number,
): [number, number] | null {
	if (total <= 0) return null;
	const z = 1.96;
	const proportion = successes / total;
	const denominator = 1 + (z * z) / total;
	const center = proportion + (z * z) / (2 * total);
	const margin =
		z *
		Math.sqrt(
			(proportion * (1 - proportion)) / total + (z * z) / (4 * total * total),
		);
	return [
		round((center - margin) / denominator),
		round((center + margin) / denominator),
	];
}

export function getShadowFairnessReport(
	minimumCohortSize = 30,
	organizationId?: string,
) {
	const db = readDb();
	const rows = new Map<
		string,
		{
			dimension: string;
			cohortHash: string;
			total: number;
			approved: number;
			approvedPrincipal: number;
			recommendedPrincipal: number;
		}
	>();
	const latestDecisionsByProposal = new Map<string, ShadowActualDecision>();
	for (const decision of [...db.actualDecisions].sort((a, b) =>
		a.decidedAt.localeCompare(b.decidedAt),
	))
		latestDecisionsByProposal.set(decision.proposalId, decision);
	for (const decision of latestDecisionsByProposal.values()) {
		const recommendation = db.recommendations.find(
			(candidate) => candidate.recommendationId === decision.recommendationId,
		);
		if (!recommendation) continue;
		const context = db.contexts.find(
			(candidate) => candidate.snapshotId === recommendation.snapshotId,
		);
		if (!context) continue;
		if (organizationId && context.organizationId !== organizationId) continue;
		const selected = recommendation.candidates.find(
			(candidate) => candidate.offerId === decision.selectedOfferId,
		);
		for (const cohort of context.fairnessCohorts) {
			const key = `${cohort.dimension}:${cohort.cohortHash}`;
			const row = rows.get(key) ?? {
				dimension: cohort.dimension,
				cohortHash: cohort.cohortHash,
				total: 0,
				approved: 0,
				approvedPrincipal: 0,
				recommendedPrincipal: 0,
			};
			row.total += 1;
			if (decision.decision === "approved") row.approved += 1;
			if (decision.decision === "approved")
				row.approvedPrincipal += selected?.principalCents ?? 0;
			row.recommendedPrincipal +=
				recommendation.candidates.find(
					(candidate) =>
						candidate.offerId === recommendation.recommendedOfferId,
				)?.principalCents ?? 0;
			rows.set(key, row);
		}
	}
	const grouped = new Map<
		string,
		typeof rows extends Map<string, infer V> ? V[] : never
	>();
	for (const row of rows.values()) {
		const values = grouped.get(row.dimension) ?? [];
		values.push(row);
		grouped.set(row.dimension, values);
	}
	const cohorts = [...rows.values()].map((row) => {
		const peers = grouped.get(row.dimension) ?? [];
		const eligiblePeers = peers.filter(
			(peer) => peer.total >= minimumCohortSize,
		);
		const bestRate = Math.max(
			0,
			...eligiblePeers.map((peer) => peer.approved / peer.total),
		);
		const suppressed = row.total < minimumCohortSize;
		const approvalRate = suppressed ? null : round(row.approved / row.total);
		const approvalRateCi95 = suppressed
			? null
			: wilsonInterval(row.approved, row.total);
		const adverseImpactRatio =
			suppressed || bestRate === 0 || approvalRate === null
				? null
				: round(approvalRate / bestRate);
		const averageRecommendedPrincipalCents = suppressed
			? null
			: Math.round(row.recommendedPrincipal / row.total);
		const bestRecommendedPrincipal = Math.max(
			0,
			...eligiblePeers.map((peer) =>
				Math.round(peer.recommendedPrincipal / peer.total),
			),
		);
		const recommendedPrincipalRatio =
			averageRecommendedPrincipalCents === null ||
			bestRecommendedPrincipal === 0
				? null
				: round(averageRecommendedPrincipalCents / bestRecommendedPrincipal);
		return {
			...row,
			approvalRate,
			approvalRateCi95,
			averageApprovedPrincipalCents:
				suppressed || row.approved === 0
					? null
					: Math.round(row.approvedPrincipal / row.approved),
			averageRecommendedPrincipalCents,
			adverseImpactRatio,
			recommendedPrincipalRatio,
			suppressed,
			flagged:
				(adverseImpactRatio !== null && adverseImpactRatio < 0.8) ||
				(recommendedPrincipalRatio !== null && recommendedPrincipalRatio < 0.8),
		};
	});
	return {
		minimumCohortSize,
		decisionFeaturesExcludeFairnessCohorts: true,
		cohorts,
		flaggedCohorts: cohorts.filter((cohort) => cohort.flagged).length,
	};
}

export function getCreditShadowDashboard(organizationId?: string) {
	const db = readDb();
	const contexts = db.contexts.filter(
		(context) => !organizationId || context.organizationId === organizationId,
	);
	const snapshotIds = new Set(contexts.map((context) => context.snapshotId));
	const recommendations = db.recommendations.filter((recommendation) =>
		snapshotIds.has(recommendation.snapshotId),
	);
	const recommendationIds = new Set(
		recommendations.map((recommendation) => recommendation.recommendationId),
	);
	const decisions = db.actualDecisions.filter((decision) =>
		recommendationIds.has(decision.recommendationId),
	);
	const decisionIds = new Set(decisions.map((decision) => decision.decisionId));
	const links = db.loanLinks.filter((link) => decisionIds.has(link.decisionId));
	const outcomes = db.outcomes.filter((outcome) =>
		decisionIds.has(outcome.decisionId),
	);
	const models = listShadowModels(organizationId);
	return {
		mode: "shadow" as const,
		fundingAuthority: "none" as const,
		contextChainValid: verifyShadowContextChain(),
		outcomeChainValid: verifyShadowOutcomeChain(),
		operationalChainsValid: verifyShadowOperationalChains(),
		models,
		promotedModel: models.find((model) => model.status === "promoted") ?? null,
		contextCount: contexts.length,
		recommendationCount: recommendations.length,
		actualDecisionCount: decisions.length,
		linkedLoanCount: links.length,
		finalOutcomeCount: outcomes.filter((outcome) => outcome.stage === "final")
			.length,
		recentRecommendations: [...recommendations]
			.sort((a, b) => b.createdAt.localeCompare(a.createdAt))
			.slice(0, 10),
		recentActualDecisions: [...decisions]
			.sort((a, b) => b.decidedAt.localeCompare(a.decidedAt))
			.slice(0, 10),
		recentOutcomes: [...outcomes]
			.sort((a, b) => b.observedAt.localeCompare(a.observedAt))
			.slice(0, 10),
		evaluation: evaluateShadowPolicy(organizationId),
		fairness: getShadowFairnessReport(30, organizationId),
	};
}

export function verifyShadowContextChain(): boolean {
	const contexts = readDb().contexts;
	return contexts.every((context, index) => {
		const { snapshotHash, ...base } = context;
		return (
			snapshotHash === hash(base) &&
			base.previousSnapshotHash ===
				(index === 0 ? null : contexts[index - 1].snapshotHash)
		);
	});
}
