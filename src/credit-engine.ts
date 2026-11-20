import { createHash, randomUUID } from "node:crypto";
import {
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";

export const CREDIT_POLICY_VERSION = "agent-credit-v2";

export const CREDIT_EVENT_TYPES = [
	"facility-opened",
	"repayment-on-time",
	"repayment-late",
	"delinquency",
	"default",
	"payment-settled",
	"chargeback",
	"collateral-verified",
] as const;

export type CreditEventType = (typeof CREDIT_EVENT_TYPES)[number];
export type CreditVerificationStatus = "pending" | "verified" | "rejected";
export type CreditVerificationSource =
	| "x402"
	| "onchain"
	| "lender"
	| "bank"
	| "servicer"
	| "manual";

export type CreditEvent = {
	version: "agent-credit-event-v1";
	eventId: string;
	idempotencyKey: string;
	payloadHash: string;
	agentId: number;
	reporterRef: string;
	type: CreditEventType;
	amountCents: number;
	currency: string;
	facilityId?: string;
	counterpartyRef?: string;
	occurredAt: string;
	verification: {
		status: CreditVerificationStatus;
		source: CreditVerificationSource;
		validatorRef?: string;
		evidenceHash?: string;
		evidenceUri?: string;
		verifiedAt?: string;
	};
	metadata?: Record<string, unknown>;
	createdAt: string;
};

export type CreditEventInput = Omit<
	CreditEvent,
	"version" | "eventId" | "payloadHash" | "occurredAt" | "createdAt"
> & { occurredAt?: string };

export type FinancialRiskTier =
	| "unrated"
	| "low"
	| "moderate"
	| "elevated"
	| "high";

export type CreditProfile = {
	version: "agent-credit-profile-v1";
	agentId: number;
	financialScore: number | null;
	confidence: number;
	status: "insufficient-history" | "building" | "established" | "impaired";
	riskTier: FinancialRiskTier;
	reasonCodes: string[];
	metrics: {
		verifiedEvents: number;
		pendingEvents: number;
		repaymentsOnTime: number;
		repaymentsLate: number;
		delinquencies: number;
		defaults: number;
		paymentsSettled: number;
		chargebacks: number;
		totalRepaidCents: number;
		totalSettledCents: number;
		totalDefaultedCents: number;
		verifiedCollateralCents: number;
		recentDefault: boolean;
		recentDelinquency: boolean;
		oldestVerifiedEventAt: string | null;
		latestVerifiedEventAt: string | null;
	};
	computedAt: string;
};

export type CreditDecisionInput = {
	requestedPrincipalCents: number;
	durationDays: number;
	collateralValueCents?: number;
};

export type TierPolicy = {
	maxDurationDays: number;
	requiredCollateralRatioBps: number;
	pricingMultiplier: number;
	capacityMultiplier: number;
};

/**
 * Behavioral reputation signal from the reputation store.  `combinedScore`
 * uses the same scale as the proxy tiers (roughly -100..100, ≥20 = standard);
 * only the positive range contributes to credit.
 */
export type ReputationSignal = {
	combinedScore: number;
	feedbackCount: number;
};

export type CreditDecisionOptions = {
	reputation?: ReputationSignal;
	/** Weight ∈ [0,1] on the reputation collateral term. */
	reputationWeight?: number;
	/** Tier policy override (bandit-selected variant). */
	tierPolicy?: TierPolicy;
	/** Learning metadata echoed into the decision for auditability. */
	learning?: CreditDecision["learning"];
};

export type CreditDecision = {
	version: "agent-credit-decision-v1";
	policyVersion: typeof CREDIT_POLICY_VERSION;
	agentId: number;
	decision: "approve" | "review" | "decline";
	riskTier: FinancialRiskTier;
	financialScore: number | null;
	confidence: number;
	reasonCodes: string[];
	requested: CreditDecisionInput;
	verifiedCollateralValueCents: number;
	verifiedCollateralRatioBps: number;
	reputationBacked: {
		applied: boolean;
		weight: number;
		combinedScore: number | null;
		feedbackCount: number;
		reputationLimitCents: number;
	};
	learning?: {
		algorithm: "ucb1-trimmed";
		reputationWeightArmIdx: number;
		policyArmIdx: number;
	};
	recommendedTerms: {
		maxPrincipalCents: number;
		maxDurationDays: number;
		requiredCollateralRatioBps: number;
		pricingMultiplier: number;
	};
	advisoryOnly: true;
	disclaimer: string;
	decidedAt: string;
};

type CreditDb = { events: CreditEvent[] };

const CREDIT_HISTORY_WINDOW_MS = 2 * 365 * 24 * 60 * 60 * 1000;
const RECENT_DEFAULT_MS = 180 * 24 * 60 * 60 * 1000;
const RECENT_DELINQUENCY_MS = 90 * 24 * 60 * 60 * 1000;
const ABSOLUTE_MAX_PRINCIPAL_CENTS = 2_500_000;

let db: CreditDb = { events: [] };
let lastMtime = 0;
let loadedFile = "";

export class CreditEventConflictError extends Error {
	constructor() {
		super("Idempotency key already exists with a different credit event");
		this.name = "CreditEventConflictError";
	}
}

export class CreditEventStateError extends Error {
	constructor() {
		super("Credit event verification is already final");
		this.name = "CreditEventStateError";
	}
}

function clamp(value: number, min: number, max: number): number {
	return Math.min(max, Math.max(min, value));
}

function round2(value: number): number {
	return Math.round(value * 100) / 100;
}

function canonicalPayload(input: CreditEventInput): Record<string, unknown> {
	return {
		idempotencyKey: input.idempotencyKey,
		agentId: input.agentId,
		reporterRef: input.reporterRef,
		type: input.type,
		amountCents: input.amountCents,
		currency: input.currency,
		facilityId: input.facilityId ?? null,
		counterpartyRef: input.counterpartyRef ?? null,
		occurredAt: input.occurredAt ?? null,
		verification: input.verification,
		metadata: input.metadata ?? null,
	};
}

function hashPayload(input: CreditEventInput): string {
	return createHash("sha256")
		.update(JSON.stringify(canonicalPayload(input)))
		.digest("hex");
}

function creditEventsFile(): string {
	return process.env.CREDIT_EVENTS_FILE ?? "./data/credit-events.json";
}

function loadDb(file: string): CreditDb {
	return readJsonFile<CreditDb>(file, { events: [] });
}

function refresh(force = false): void {
	const file = creditEventsFile();
	if (file !== loadedFile) force = true;
	const mtime = fileMtimeMs(file);
	if (!force && mtime <= lastMtime) return;
	db = loadDb(file);
	lastMtime = mtime;
	loadedFile = file;
}

refresh(true);

export async function recordCreditEvent(
	input: CreditEventInput,
): Promise<{ event: CreditEvent; created: boolean }> {
	const payloadHash = hashPayload(input);
	const file = creditEventsFile();
	return withFileLock(file, () => {
		const current = loadDb(file);
		const existing = current.events.find(
			(event) =>
				event.reporterRef === input.reporterRef &&
				event.idempotencyKey === input.idempotencyKey,
		);
		if (existing) {
			if (existing.payloadHash !== payloadHash) {
				throw new CreditEventConflictError();
			}
			return { event: existing, created: false };
		}

		const event: CreditEvent = {
			version: "agent-credit-event-v1",
			eventId: `ce_${randomUUID()}`,
			payloadHash,
			createdAt: new Date().toISOString(),
			...input,
			occurredAt: input.occurredAt ?? new Date().toISOString(),
		};
		current.events.unshift(event);
		current.events = current.events.slice(0, 50_000);
		writeJsonFileAtomic(file, current);
		db = current;
		lastMtime = fileMtimeMs(file);
		loadedFile = file;
		return { event, created: true };
	});
}

export function listCreditEvents(agentId: number, limit = 50): CreditEvent[] {
	refresh();
	return db.events.filter((event) => event.agentId === agentId).slice(0, limit);
}

/** All stored credit events, newest first (bounded by the 50k storage cap). */
export function listAllCreditEvents(limit = 50_000): CreditEvent[] {
	refresh();
	return db.events.slice(0, limit);
}

export async function setCreditEventVerification(
	eventId: string,
	verification: Omit<CreditEvent["verification"], "verifiedAt"> & {
		status: "verified" | "rejected";
	},
): Promise<{ event: CreditEvent; changed: boolean } | null> {
	const file = creditEventsFile();
	return withFileLock(file, () => {
		const current = loadDb(file);
		const index = current.events.findIndex(
			(event) => event.eventId === eventId,
		);
		if (index < 0) return null;
		const existing = current.events[index];
		if (existing.verification.status !== "pending") {
			const sameFinalState =
				existing.verification.status === verification.status &&
				existing.verification.source === verification.source &&
				existing.verification.validatorRef === verification.validatorRef &&
				existing.verification.evidenceHash === verification.evidenceHash &&
				existing.verification.evidenceUri === verification.evidenceUri;
			if (!sameFinalState) throw new CreditEventStateError();
			return { event: existing, changed: false };
		}

		const event: CreditEvent = {
			...existing,
			verification: {
				...verification,
				verifiedAt: new Date().toISOString(),
			},
		};
		current.events[index] = event;
		writeJsonFileAtomic(file, current);
		db = current;
		lastMtime = fileMtimeMs(file);
		loadedFile = file;
		return { event, changed: true };
	});
}

function recencyWeight(occurredAt: string, nowMs: number): number {
	const ageMs = Math.max(0, nowMs - Date.parse(occurredAt));
	const ageYears = ageMs / (365 * 24 * 60 * 60 * 1000);
	return 0.5 ** ageYears;
}

function creditRiskTier(score: number | null): FinancialRiskTier {
	if (score === null) return "unrated";
	if (score >= 80) return "low";
	if (score >= 65) return "moderate";
	if (score >= 50) return "elevated";
	return "high";
}

export function buildCreditProfile(
	agentId: number,
	events: CreditEvent[],
	now = new Date(),
): CreditProfile {
	const nowMs = now.getTime();
	const agentEvents = events.filter((event) => event.agentId === agentId);
	const verified = agentEvents.filter(
		(event) =>
			event.verification.status === "verified" &&
			Date.parse(event.occurredAt) <= nowMs &&
			nowMs - Date.parse(event.occurredAt) <= CREDIT_HISTORY_WINDOW_MS,
	);
	const pendingEvents = agentEvents.filter(
		(event) => event.verification.status === "pending",
	).length;

	let repaymentPositive = 0;
	let paymentPositive = 0;
	let negativeImpact = 0;
	let totalRepaidCents = 0;
	let totalSettledCents = 0;
	let totalDefaultedCents = 0;
	let verifiedCollateralCents = 0;
	let repaymentsOnTime = 0;
	let repaymentsLate = 0;
	let delinquencies = 0;
	let defaults = 0;
	let paymentsSettled = 0;
	let chargebacks = 0;
	let recentDefault = false;
	let recentDelinquency = false;
	const sources = new Set<CreditVerificationSource>();

	for (const event of verified) {
		const weight = recencyWeight(event.occurredAt, nowMs);
		const ageMs = nowMs - Date.parse(event.occurredAt);
		sources.add(event.verification.source);
		switch (event.type) {
			case "repayment-on-time":
				repaymentsOnTime++;
				totalRepaidCents += event.amountCents;
				repaymentPositive += 7 * weight;
				break;
			case "repayment-late":
				repaymentsLate++;
				totalRepaidCents += event.amountCents;
				negativeImpact -= 10 * weight;
				break;
			case "delinquency":
				delinquencies++;
				negativeImpact -= 18 * weight;
				recentDelinquency ||= ageMs <= RECENT_DELINQUENCY_MS;
				break;
			case "default":
				defaults++;
				totalDefaultedCents += event.amountCents;
				negativeImpact -= 40 * weight;
				recentDefault ||= ageMs <= RECENT_DEFAULT_MS;
				break;
			case "payment-settled":
				paymentsSettled++;
				totalSettledCents += event.amountCents;
				paymentPositive += 2 * weight;
				break;
			case "chargeback":
				chargebacks++;
				negativeImpact -= 18 * weight;
				break;
			case "collateral-verified":
				verifiedCollateralCents = Math.max(
					verifiedCollateralCents,
					event.amountCents,
				);
				break;
			case "facility-opened":
				break;
		}
	}

	const scoreBearingEvents =
		repaymentsOnTime +
		repaymentsLate +
		delinquencies +
		defaults +
		paymentsSettled +
		chargebacks;
	const financialScore =
		scoreBearingEvents === 0
			? null
			: clamp(
					Math.round(
						50 +
							Math.min(30, repaymentPositive) +
							Math.min(15, paymentPositive) +
							negativeImpact,
					),
					0,
					100,
				);
	const observedVolumeCents =
		totalRepaidCents + totalSettledCents + totalDefaultedCents;
	const confidence =
		scoreBearingEvents === 0
			? 0
			: round2(
					clamp(
						0.08 +
							Math.min(0.5, scoreBearingEvents * 0.07) +
							Math.min(0.12, sources.size * 0.04) +
							Math.min(0.25, observedVolumeCents / 1_000_000),
						0,
						0.95,
					),
				);
	const riskTier = creditRiskTier(financialScore);
	const status =
		financialScore === null
			? "insufficient-history"
			: financialScore < 40
				? "impaired"
				: confidence >= 0.55
					? "established"
					: "building";
	const reasonCodes: string[] = [];
	if (financialScore === null) reasonCodes.push("CREDIT_NO_VERIFIED_HISTORY");
	if (repaymentsOnTime > 0) reasonCodes.push("CREDIT_ON_TIME_HISTORY");
	if (repaymentsLate > 0) reasonCodes.push("CREDIT_LATE_REPAYMENT");
	if (delinquencies > 0) reasonCodes.push("CREDIT_DELINQUENCY_HISTORY");
	if (defaults > 0) reasonCodes.push("CREDIT_DEFAULT_HISTORY");
	if (paymentsSettled > 0) reasonCodes.push("CREDIT_PAYMENT_HISTORY");
	if (chargebacks > 0) reasonCodes.push("CREDIT_CHARGEBACK_HISTORY");
	if (verifiedCollateralCents > 0)
		reasonCodes.push("CREDIT_COLLATERAL_VERIFIED");
	if (pendingEvents > 0) reasonCodes.push("CREDIT_PENDING_EVENTS_EXCLUDED");

	const ordered = verified
		.map((event) => event.occurredAt)
		.sort((a, b) => Date.parse(a) - Date.parse(b));
	return {
		version: "agent-credit-profile-v1",
		agentId,
		financialScore,
		confidence,
		status,
		riskTier,
		reasonCodes,
		metrics: {
			verifiedEvents: verified.length,
			pendingEvents,
			repaymentsOnTime,
			repaymentsLate,
			delinquencies,
			defaults,
			paymentsSettled,
			chargebacks,
			totalRepaidCents,
			totalSettledCents,
			totalDefaultedCents,
			verifiedCollateralCents,
			recentDefault,
			recentDelinquency,
			oldestVerifiedEventAt: ordered.at(0) ?? null,
			latestVerifiedEventAt: ordered.at(-1) ?? null,
		},
		computedAt: now.toISOString(),
	};
}

export function getCreditProfile(
	agentId: number,
	now = new Date(),
): CreditProfile {
	return buildCreditProfile(agentId, listCreditEvents(agentId, 50_000), now);
}

/**
 * Reputation as intangible collateral.
 *
 * A high behavioral reputation earns a small unsecured limit on top of the
 * history/collateral limits.  Deliberately conservative: capped at
 * REPUTATION_LIMIT_BASE_CENTS × weight, scaled by the normalized score and a
 * sample-size factor, and withheld entirely for impaired or high-risk
 * profiles and anyone with a recent verified default.  The weight is the
 * lever the reputation-weight bandit learns (credit-bandit.ts).
 */
export const DEFAULT_REPUTATION_WEIGHT = 0.25;
const REPUTATION_LIMIT_BASE_CENTS = 100_000;
const REPUTATION_MIN_FEEDBACK = 3;
const REPUTATION_FULL_FEEDBACK = 25;

export function reputationCollateralCents(
	reputation: ReputationSignal | undefined,
	profile: CreditProfile,
	weight: number,
): number {
	if (!reputation || weight <= 0) return 0;
	if (profile.riskTier === "high" || profile.status === "impaired") return 0;
	if (profile.metrics.recentDefault) return 0;
	if (reputation.feedbackCount < REPUTATION_MIN_FEEDBACK) return 0;
	const normalizedScore = clamp(reputation.combinedScore, 0, 100) / 100;
	if (normalizedScore === 0) return 0;
	const sampleFactor = clamp(
		reputation.feedbackCount / REPUTATION_FULL_FEEDBACK,
		0,
		1,
	);
	return Math.floor(
		REPUTATION_LIMIT_BASE_CENTS *
			clamp(weight, 0, 1) *
			normalizedScore *
			sampleFactor,
	);
}

export function defaultPolicyForTier(tier: FinancialRiskTier): TierPolicy {
	switch (tier) {
		case "low":
			return {
				maxDurationDays: 90,
				requiredCollateralRatioBps: 0,
				pricingMultiplier: 1,
				capacityMultiplier: 1.5,
			};
		case "moderate":
			return {
				maxDurationDays: 60,
				requiredCollateralRatioBps: 5_000,
				pricingMultiplier: 1.15,
				capacityMultiplier: 1,
			};
		case "elevated":
			return {
				maxDurationDays: 30,
				requiredCollateralRatioBps: 10_000,
				pricingMultiplier: 1.4,
				capacityMultiplier: 0.6,
			};
		case "high":
			return {
				maxDurationDays: 14,
				requiredCollateralRatioBps: 12_500,
				pricingMultiplier: 2,
				capacityMultiplier: 0.25,
			};
		case "unrated":
			return {
				maxDurationDays: 7,
				requiredCollateralRatioBps: 12_500,
				pricingMultiplier: 2.25,
				capacityMultiplier: 0,
			};
	}
}

export function makeCreditDecision(
	profile: CreditProfile,
	request: CreditDecisionInput,
	now = new Date(),
	options?: CreditDecisionOptions,
): CreditDecision {
	const tierPolicy =
		options?.tierPolicy ?? defaultPolicyForTier(profile.riskTier);
	const reputationWeight = clamp(
		options?.reputationWeight ?? DEFAULT_REPUTATION_WEIGHT,
		0,
		1,
	);
	const reputationLimitCents = reputationCollateralCents(
		options?.reputation,
		profile,
		reputationWeight,
	);
	const submittedCollateral = request.collateralValueCents ?? 0;
	const verifiedCollateralValueCents = Math.min(
		submittedCollateral,
		profile.metrics.verifiedCollateralCents,
	);
	const verifiedCollateralRatioBps = Math.floor(
		(verifiedCollateralValueCents / request.requestedPrincipalCents) * 10_000,
	);
	const observedCapacityCents =
		profile.metrics.totalRepaidCents * 0.5 +
		profile.metrics.totalSettledCents * 0.1;
	const confidenceMultiplier = 0.5 + profile.confidence * 0.5;
	const historyLimitCents = Math.floor(
		observedCapacityCents *
			tierPolicy.capacityMultiplier *
			confidenceMultiplier,
	);
	const collateralLimitCents =
		tierPolicy.requiredCollateralRatioBps === 0
			? 0
			: Math.floor(
					(verifiedCollateralValueCents * 10_000) /
						tierPolicy.requiredCollateralRatioBps,
				);
	const maxPrincipalCents = clamp(
		Math.max(historyLimitCents, collateralLimitCents) + reputationLimitCents,
		0,
		ABSOLUTE_MAX_PRINCIPAL_CENTS,
	);
	const reasonCodes = [...profile.reasonCodes];
	if (reputationLimitCents > 0) reasonCodes.push("CREDIT_REPUTATION_BACKED");
	const hasRequiredCollateral =
		tierPolicy.requiredCollateralRatioBps === 0 ||
		verifiedCollateralRatioBps >= tierPolicy.requiredCollateralRatioBps;

	let decision: CreditDecision["decision"] = "approve";
	if (profile.metrics.recentDefault) {
		decision = "decline";
		reasonCodes.push("CREDIT_RECENT_DEFAULT");
	} else if (profile.financialScore !== null && profile.financialScore < 35) {
		decision = "decline";
		reasonCodes.push("CREDIT_SCORE_BELOW_POLICY");
	} else if (profile.financialScore === null) {
		decision = "review";
		reasonCodes.push("CREDIT_MANUAL_REVIEW_REQUIRED");
	} else if (profile.metrics.recentDelinquency) {
		decision = "review";
		reasonCodes.push("CREDIT_RECENT_DELINQUENCY");
	} else if (profile.confidence < 0.35) {
		decision = "review";
		reasonCodes.push("CREDIT_LOW_CONFIDENCE");
	} else if (request.durationDays > tierPolicy.maxDurationDays) {
		decision = "review";
		reasonCodes.push("CREDIT_DURATION_ABOVE_POLICY");
	} else if (request.requestedPrincipalCents > maxPrincipalCents) {
		decision = "review";
		reasonCodes.push("CREDIT_AMOUNT_ABOVE_OBSERVED_CAPACITY");
	} else if (!hasRequiredCollateral) {
		decision = "review";
		reasonCodes.push("CREDIT_COLLATERAL_BELOW_POLICY");
	} else {
		reasonCodes.push("CREDIT_WITHIN_POLICY");
	}

	return {
		version: "agent-credit-decision-v1",
		policyVersion: CREDIT_POLICY_VERSION,
		agentId: profile.agentId,
		decision,
		riskTier: profile.riskTier,
		financialScore: profile.financialScore,
		confidence: profile.confidence,
		reasonCodes: [...new Set(reasonCodes)],
		requested: request,
		verifiedCollateralValueCents,
		verifiedCollateralRatioBps,
		reputationBacked: {
			applied: reputationLimitCents > 0,
			weight: reputationWeight,
			combinedScore: options?.reputation?.combinedScore ?? null,
			feedbackCount: options?.reputation?.feedbackCount ?? 0,
			reputationLimitCents,
		},
		...(options?.learning ? { learning: options.learning } : {}),
		recommendedTerms: {
			maxPrincipalCents,
			maxDurationDays: tierPolicy.maxDurationDays,
			requiredCollateralRatioBps: tierPolicy.requiredCollateralRatioBps,
			pricingMultiplier: tierPolicy.pricingMultiplier,
		},
		advisoryOnly: true,
		disclaimer:
			"Decision support only. This response does not originate a loan or replace identity, fraud, compliance, affordability, legal, or collateral-enforcement checks.",
		decidedAt: now.toISOString(),
	};
}
