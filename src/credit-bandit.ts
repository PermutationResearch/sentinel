/**
 * Credit-domain bandits: learn (1) how much weight behavioral reputation
 * deserves as intangible collateral and (2) which tier-policy variant
 * produces the best repayment outcomes.
 *
 * Reuses the UCB1 core from bandit.ts (trimmed-mean reward, poisoning
 * resistance) and the domain-keyed persistence from bandit-store.ts.
 * Two domains per (clientId, financial risk tier):
 *
 *   credit-repw:<tier>   arms = reputation weight coefficients
 *   credit-policy:<tier> arms = tier-policy variant indices
 *
 * Untrained bandits serve the static defaults (DEFAULT_REPUTATION_WEIGHT and
 * defaultPolicyForTier), so behaviour is unchanged until verified repayment
 * outcomes accumulate.
 *
 * Delayed-reward attribution
 * ──────────────────────────
 * Decisions are advisory; the reward arrives months later as verified credit
 * events.  Each issued decision records an attribution (clientId, agentId,
 * facilityId, arm indices, exposure).  When a repayment-outcome event is
 * verified, the attribution is resolved — by exact facilityId match first,
 * falling back to the agent's most recent *facility-less* attribution inside
 * a short window (a verified facility-opened event binds that attribution to
 * its facilityId, so subsequent events match exactly).  Only *verified*
 * events reach this module, and the trimmed-mean estimator absorbs residual
 * reward poisoning.
 *
 * Profit-weighted rewards
 * ───────────────────────
 * Rewards mirror the shadow module's economics rather than a binary map:
 *
 *   reward = clamp(0.5 + (gainCents − lossCents) / exposure / 2, 0, 1)
 *
 * Gain is a margin proxy (BASE_MARGIN_BPS × the attributed pricing
 * multiplier) on repaid amounts; loss is the defaulted / charged-back amount.
 * 0.5 is economic-neutral: a small partial default on a large exposure barely
 * moves an arm, a full default zeroes it — matching lending's asymmetry where
 * one default outweighs many interest margins.
 *
 * Network scope (data flywheel)
 * ─────────────────────────────
 * Every observation also updates a shared NETWORK_SCOPE state pooled across
 * tenants (arm statistics only — no identifiers or amounts are stored).  A
 * tenant with fewer than MIN_TENANT_PULLS observations in a domain selects
 * from the network state, so new tenants start from the whole network's
 * experience instead of cold.  backfillNetworkBanditFromHistory() seeds the
 * network baseline from historical verified outcomes, attributed to the
 * static-policy arms that factually produced them.
 */

import { randomUUID } from "node:crypto";
import {
	type BanditState,
	customState,
	recordOutcome,
	selectArm,
} from "./bandit.js";
import { commitDomainState, loadDomainState } from "./bandit-store.js";
import {
	buildCreditProfile,
	type CreditEvent,
	type CreditEventType,
	DEFAULT_REPUTATION_WEIGHT,
	defaultPolicyForTier,
	type FinancialRiskTier,
	listAllCreditEvents,
	type TierPolicy,
} from "./credit-engine.js";
import {
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";

export const REPUTATION_WEIGHT_ARMS = [0, 0.1, 0.25, 0.5] as const;
export const REPUTATION_WEIGHT_DEFAULT_ARM = REPUTATION_WEIGHT_ARMS.indexOf(
	DEFAULT_REPUTATION_WEIGHT,
);

/** Shared cross-tenant bandit scope. Caller ids can never collide with it. */
export const NETWORK_SCOPE = "__network__";

/** Below this many pulls in a domain, a tenant selects from NETWORK_SCOPE. */
export const MIN_TENANT_PULLS = 25;

/** Annualized-ish gross margin proxy at pricingMultiplier = 1. */
const BASE_MARGIN_BPS = 800;

/** Event types that carry an outcome signal for the bandits. */
const OUTCOME_EVENT_TYPES: ReadonlySet<CreditEventType> = new Set([
	"repayment-on-time",
	"repayment-late",
	"delinquency",
	"default",
	"chargeback",
]);

/** Facility-bound attributions older than this can no longer receive rewards. */
const ATTRIBUTION_WINDOW_MS = 400 * 24 * 60 * 60 * 1000;
/** Facility-less fallback matches use a much shorter window. */
const UNBOUND_ATTRIBUTION_WINDOW_MS = 90 * 24 * 60 * 60 * 1000;
const ATTRIBUTION_CAP = 20_000;

/**
 * Profit-weighted reward on the shadow module's scale: 0.5 is economic-
 * neutral, 1 caps at gains ≥ exposure, 0 at losses ≥ exposure.  `exposure`
 * is the attributed principal (falling back to the event amount when the
 * attribution predates exposure tracking).
 */
export function computeOutcomeReward(
	type: CreditEventType,
	amountCents: number,
	exposureCents: number,
	pricingMultiplier: number,
): number | null {
	if (!OUTCOME_EVENT_TYPES.has(type)) return null;
	const margin = (BASE_MARGIN_BPS * Math.max(1, pricingMultiplier)) / 10_000;
	let gainCents = 0;
	let lossCents = 0;
	switch (type) {
		case "repayment-on-time":
			gainCents = amountCents * margin;
			break;
		case "repayment-late":
			// Half margin: paid, but late cash flows erode the spread.
			gainCents = amountCents * margin * 0.5;
			break;
		case "delinquency":
			// Provisional distress: reserve a quarter of the amount.
			lossCents = amountCents * 0.25;
			break;
		case "default":
		case "chargeback":
			lossCents = amountCents;
			break;
		default:
			return null;
	}
	const exposure = Math.max(1, exposureCents);
	const reward = 0.5 + (gainCents - lossCents) / exposure / 2;
	return Math.max(0, Math.min(1, reward));
}

function round2(value: number): number {
	return Math.round(value * 100) / 100;
}

/**
 * Candidate policy variants per tier.  Arm 0 is the static default from
 * defaultPolicyForTier, so the untrained bandit reproduces current policy.
 * Duration caps are left untouched across variants — they gate compliance
 * review, not pricing.
 */
export function tierPolicyArms(tier: FinancialRiskTier): TierPolicy[] {
	const base = defaultPolicyForTier(tier);
	const tighter: TierPolicy = {
		...base,
		requiredCollateralRatioBps: Math.round(
			base.requiredCollateralRatioBps * 1.25,
		),
		pricingMultiplier: round2(base.pricingMultiplier * 1.15),
		capacityMultiplier: round2(base.capacityMultiplier * 0.85),
	};
	const looser: TierPolicy = {
		...base,
		requiredCollateralRatioBps: Math.round(
			base.requiredCollateralRatioBps * 0.85,
		),
		pricingMultiplier: round2(Math.max(1, base.pricingMultiplier * 0.92)),
		capacityMultiplier: round2(base.capacityMultiplier * 1.15),
	};
	return [base, tighter, looser];
}

function repWeightDomain(tier: FinancialRiskTier): string {
	return `credit-repw:${tier}`;
}

function policyDomain(tier: FinancialRiskTier): string {
	return `credit-policy:${tier}`;
}

async function loadRepWeightState(
	clientId: string,
	tier: FinancialRiskTier,
): Promise<BanditState> {
	const domain = repWeightDomain(tier);
	return loadDomainState(clientId, domain, () =>
		customState(
			clientId,
			domain,
			REPUTATION_WEIGHT_ARMS,
			REPUTATION_WEIGHT_DEFAULT_ARM,
		),
	);
}

async function loadPolicyState(
	clientId: string,
	tier: FinancialRiskTier,
): Promise<BanditState> {
	const domain = policyDomain(tier);
	const armCount = tierPolicyArms(tier).length;
	return loadDomainState(clientId, domain, () =>
		customState(
			clientId,
			domain,
			Array.from({ length: armCount }, (_, index) => index),
			0,
		),
	);
}

export type BanditScope = "tenant" | "network";

export type CreditArmSelection = {
	reputationWeight: number;
	reputationWeightArmIdx: number;
	reputationWeightScope: BanditScope;
	tierPolicy: TierPolicy;
	policyArmIdx: number;
	policyScope: BanditScope;
};

/**
 * Select the reputation-weight and policy-variant arms for a decision.
 *
 * Each domain selects from the tenant's own state once it has accumulated
 * MIN_TENANT_PULLS observations; before that it borrows the pooled
 * NETWORK_SCOPE state, so a brand-new tenant starts from the network's
 * learned arms instead of the untrained defaults.
 */
export async function selectCreditArms(
	clientId: string,
	tier: FinancialRiskTier,
): Promise<CreditArmSelection> {
	const [weightState, policyState, networkWeightState, networkPolicyState] =
		await Promise.all([
			loadRepWeightState(clientId, tier),
			loadPolicyState(clientId, tier),
			loadRepWeightState(NETWORK_SCOPE, tier),
			loadPolicyState(NETWORK_SCOPE, tier),
		]);
	const weightScope: BanditScope =
		weightState.totalPulls >= MIN_TENANT_PULLS ? "tenant" : "network";
	const policyScope: BanditScope =
		policyState.totalPulls >= MIN_TENANT_PULLS ? "tenant" : "network";
	const weightArmIdx = selectArm(
		weightScope === "tenant" ? weightState : networkWeightState,
	);
	const policyArmIdx = selectArm(
		policyScope === "tenant" ? policyState : networkPolicyState,
	);
	const policyArms = tierPolicyArms(tier);
	return {
		reputationWeight:
			weightState.arms[weightArmIdx]?.multiplier ?? DEFAULT_REPUTATION_WEIGHT,
		reputationWeightArmIdx: weightArmIdx,
		reputationWeightScope: weightScope,
		tierPolicy: policyArms[policyArmIdx] ?? policyArms[0],
		policyArmIdx,
		policyScope,
	};
}

// ── Decision → outcome attribution ───────────────────────────────────────────

export type CreditArmAttribution = {
	attributionId: string;
	clientId: string;
	agentId: number;
	facilityId: string | null;
	riskTier: FinancialRiskTier;
	reputationWeightArmIdx: number;
	policyArmIdx: number;
	/** Advisory exposure backing profit-weighted rewards. */
	requestedPrincipalCents?: number;
	/** Pricing multiplier of the recommended terms (margin proxy input). */
	pricingMultiplier?: number;
	decidedAt: string;
};

type AttributionDb = {
	attributions: CreditArmAttribution[];
	/** Newest event createdAt already replayed by the network backfill. */
	backfillWatermark?: string;
};

let db: AttributionDb = { attributions: [] };
let lastMtime = 0;
let loadedFile = "";

function attributionsFile(): string {
	return (
		process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE ??
		"./data/credit-bandit-attributions.json"
	);
}

function refresh(force = false): void {
	const file = attributionsFile();
	if (file !== loadedFile) force = true;
	const mtime = fileMtimeMs(file);
	if (!force && mtime <= lastMtime) return;
	db = readJsonFile<AttributionDb>(file, { attributions: [] });
	lastMtime = mtime;
	loadedFile = file;
}

export async function recordCreditArmAttribution(
	input: Omit<CreditArmAttribution, "attributionId" | "decidedAt">,
): Promise<CreditArmAttribution> {
	const file = attributionsFile();
	return withFileLock(file, () => {
		const current = readJsonFile<AttributionDb>(file, { attributions: [] });
		const attribution: CreditArmAttribution = {
			...input,
			attributionId: `cba_${randomUUID()}`,
			decidedAt: new Date().toISOString(),
		};
		current.attributions.unshift(attribution);
		current.attributions = current.attributions.slice(0, ATTRIBUTION_CAP);
		writeJsonFileAtomic(file, current);
		db = current;
		lastMtime = fileMtimeMs(file);
		loadedFile = file;
		return attribution;
	});
}

export function listCreditArmAttributions(
	agentId?: number,
	limit = 50,
): CreditArmAttribution[] {
	refresh();
	const rows =
		agentId === undefined
			? db.attributions
			: db.attributions.filter((row) => row.agentId === agentId);
	return rows.slice(0, limit);
}

/**
 * Newest-first search (`attributions` is newest-first via unshift):
 *   1. Exact (agentId, facilityId) match inside the full window.
 *   2. Fallback: the agent's most recent *facility-less* attribution inside
 *      the short unbound window.  An attribution recorded for a different
 *      facility is never credited.
 */
function findAttribution(event: CreditEvent): CreditArmAttribution | null {
	refresh();
	const eventMs = Date.parse(event.occurredAt);
	const inWindow = (row: CreditArmAttribution, windowMs: number) => {
		const decidedMs = Date.parse(row.decidedAt);
		return (
			decidedMs <= eventMs + 5 * 60 * 1000 && eventMs - decidedMs <= windowMs
		);
	};
	if (event.facilityId) {
		const exact = db.attributions.find(
			(row) =>
				row.agentId === event.agentId &&
				row.facilityId === event.facilityId &&
				inWindow(row, ATTRIBUTION_WINDOW_MS),
		);
		if (exact) return exact;
	}
	return (
		db.attributions.find(
			(row) =>
				row.agentId === event.agentId &&
				row.facilityId === null &&
				inWindow(row, UNBOUND_ATTRIBUTION_WINDOW_MS),
		) ?? null
	);
}

/**
 * A verified facility-opened event binds the agent's most recent facility-less
 * attribution to that facilityId, so every later event on the facility matches
 * exactly instead of relying on the fallback.  Returns true when a binding was
 * made.
 */
async function bindAttributionFacility(event: CreditEvent): Promise<boolean> {
	if (!event.facilityId) return false;
	const file = attributionsFile();
	return withFileLock(file, () => {
		const current = readJsonFile<AttributionDb>(file, { attributions: [] });
		const eventMs = Date.parse(event.occurredAt);
		const alreadyBound = current.attributions.some(
			(row) =>
				row.agentId === event.agentId && row.facilityId === event.facilityId,
		);
		if (alreadyBound) return false;
		const candidate = current.attributions.find((row) => {
			const decidedMs = Date.parse(row.decidedAt);
			return (
				row.agentId === event.agentId &&
				row.facilityId === null &&
				decidedMs <= eventMs + 5 * 60 * 1000 &&
				eventMs - decidedMs <= UNBOUND_ATTRIBUTION_WINDOW_MS
			);
		});
		if (!candidate) return false;
		candidate.facilityId = event.facilityId ?? null;
		writeJsonFileAtomic(file, current);
		db = current;
		lastMtime = fileMtimeMs(file);
		loadedFile = file;
		return true;
	});
}

/** Apply a reward to both the owning scope's arms and the pooled network. */
async function applyReward(
	clientId: string,
	tier: FinancialRiskTier,
	weightArmIdx: number,
	policyArmIdx: number,
	reward: number,
): Promise<void> {
	const scopes =
		clientId === NETWORK_SCOPE ? [clientId] : [clientId, NETWORK_SCOPE];
	for (const scope of scopes) {
		const [weightState, policyState] = await Promise.all([
			loadRepWeightState(scope, tier),
			loadPolicyState(scope, tier),
		]);
		if (weightArmIdx < weightState.arms.length) {
			commitDomainState(recordOutcome(weightState, weightArmIdx, reward));
		}
		if (policyArmIdx < policyState.arms.length) {
			commitDomainState(recordOutcome(policyState, policyArmIdx, reward));
		}
	}
}

/**
 * Apply the profit-weighted reward from a verified credit event to the arms
 * that produced the attributed decision (and to the pooled network scope).
 * Verified facility-opened events bind attributions instead of rewarding.
 * Returns true when a reward was applied.
 *
 * Call sites guarantee this runs at most once per event: on creation with
 * verified status, or on the single pending→verified transition.
 */
export async function observeVerifiedCreditEvent(
	event: CreditEvent,
): Promise<boolean> {
	if (event.verification.status !== "verified") return false;
	if (event.type === "facility-opened") {
		await bindAttributionFacility(event);
		return false;
	}
	if (!OUTCOME_EVENT_TYPES.has(event.type)) return false;
	const attribution = findAttribution(event);
	if (!attribution) return false;

	const pricingMultiplier =
		attribution.pricingMultiplier ??
		tierPolicyArms(attribution.riskTier)[attribution.policyArmIdx]
			?.pricingMultiplier ??
		1;
	const reward = computeOutcomeReward(
		event.type,
		event.amountCents,
		attribution.requestedPrincipalCents ?? event.amountCents,
		pricingMultiplier,
	);
	if (reward === null) return false;

	await applyReward(
		attribution.clientId,
		attribution.riskTier,
		attribution.reputationWeightArmIdx,
		attribution.policyArmIdx,
		reward,
	);
	return true;
}

// ── Network backfill from historical outcomes ────────────────────────────────

/**
 * Seed the NETWORK_SCOPE bandit baseline from historical verified outcome
 * events.  Every pre-existing outcome was produced under the static policy —
 * zero reputation weight (arm 0) and the default tier policy (arm 0) — so
 * replaying them there is factual attribution, and gives UCB1 a calibrated
 * baseline the alternative arms must beat.
 *
 * Idempotent: a watermark on event.createdAt skips already-replayed events,
 * and events that resolve to a live attribution are skipped (they are or will
 * be rewarded through observeVerifiedCreditEvent).
 */
export async function backfillNetworkBanditFromHistory(): Promise<{
	processed: number;
	skipped: number;
	watermark: string | null;
}> {
	refresh();
	const watermark = db.backfillWatermark ?? "";
	const allEvents = listAllCreditEvents();
	const candidates = allEvents
		.filter(
			(event) =>
				event.verification.status === "verified" &&
				OUTCOME_EVENT_TYPES.has(event.type) &&
				event.createdAt > watermark,
		)
		.sort((a, b) => a.occurredAt.localeCompare(b.occurredAt));

	let processed = 0;
	let skipped = 0;
	let newWatermark = watermark;
	for (const event of candidates) {
		if (event.createdAt > newWatermark) newWatermark = event.createdAt;
		if (findAttribution(event)) {
			skipped++;
			continue;
		}
		// Risk tier as the decision would have seen it: profile from events
		// strictly before this outcome.
		const asOf = new Date(Date.parse(event.occurredAt) - 1);
		const tier = buildCreditProfile(event.agentId, allEvents, asOf).riskTier;
		const reward = computeOutcomeReward(
			event.type,
			event.amountCents,
			event.amountCents,
			defaultPolicyForTier(tier).pricingMultiplier,
		);
		if (reward === null) {
			skipped++;
			continue;
		}
		await applyReward(NETWORK_SCOPE, tier, 0, 0, reward);
		processed++;
	}

	if (newWatermark !== watermark) {
		const file = attributionsFile();
		await withFileLock(file, () => {
			const current = readJsonFile<AttributionDb>(file, { attributions: [] });
			current.backfillWatermark = newWatermark;
			writeJsonFileAtomic(file, current);
			db = current;
			lastMtime = fileMtimeMs(file);
			loadedFile = file;
		});
	}
	return {
		processed,
		skipped,
		watermark: newWatermark || null,
	};
}

/** Observability snapshot of both credit bandit domains for a tenant. */
export async function getCreditBanditSnapshot(clientId: string): Promise<{
	reputationWeight: BanditState[];
	policy: BanditState[];
}> {
	const tiers: FinancialRiskTier[] = [
		"unrated",
		"low",
		"moderate",
		"elevated",
		"high",
	];
	const [reputationWeight, policy] = await Promise.all([
		Promise.all(tiers.map((tier) => loadRepWeightState(clientId, tier))),
		Promise.all(tiers.map((tier) => loadPolicyState(clientId, tier))),
	]);
	return { reputationWeight, policy };
}
