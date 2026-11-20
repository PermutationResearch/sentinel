/**
 * Tenant-level proxy policies.
 *
 * Each ProxyClient can carry a partial `policy` object that overrides the
 * DEFAULT_POLICY fields on a per-tenant basis.  Missing fields fall back to
 * the defaults, so operators only need to declare what they want to change.
 *
 * Key policy dimensions:
 *   mode                       – 'block' | 'surcharge' | 'observe'
 *   blockOnInjection           – block (or just log) when injection is found
 *   reputationBlockThreshold   – combined-score cutoff for blocking (default −40)
 *   surchargeMultipliers       – per-tier cost multiplier overrides
 *   inspectTimeoutMs           – hard timeout on the ML inspector call
 *   bypassPaths                – path prefixes that skip all scanning
 *   promptFields               – JSON body fields to extract for scanning
 *   observeOnly                – when true, never block — only log decisions
 */

import {
	normalizeProviderAdapter,
	providerAdapterPromptFields,
} from "./provider-adapters.js";
import type { ProxyClient } from "./proxy-store.js";

export type PolicyMode = "block" | "surcharge" | "observe";
export type ProductTierPreset = "insight" | "enforcement";

export type SurchargeMultipliers = {
	trusted: number; // score ≥ 20
	questionable: number; // 0 ≤ score < 20
	risky: number; // −20 ≤ score < 0
	flagged: number; // −50 ≤ score < −20
	trapFlagged: number; // score < −50 or trap tag
};

/**
 * Optional latency injection and context truncation applied to risky/flagged requests
 * that pass through without a hard block (mode=surcharge or mode=observe, or for
 * scores between challengeThreshold and reputationBlockThreshold).
 *
 * latencyMs     – add this many ms of artificial delay to the upstream response
 * truncateRatio – trim response body to this fraction of its original length (0–1)
 */
export type DegradePolicy = {
	latencyMs: number;
	truncateRatio: number;
};

export type TenantPolicy = {
	mode: PolicyMode;
	blockOnInjection: boolean;
	reputationBlockThreshold: number;
	/**
	 * Score threshold below which the proxy emits a `challenge` decision rather than
	 * a hard `block`.  Must be ≥ reputationBlockThreshold.  When set, requests with
	 * a score between challengeThreshold and reputationBlockThreshold get a `challenge`
	 * receipt and are degraded (latency + optional truncation) instead of blocked.
	 * Default: null (no challenge zone — scores either block or pass).
	 */
	challengeThreshold: number | null;
	/**
	 * Degradation applied to requests in the challenge zone (score between
	 * challengeThreshold and reputationBlockThreshold) and to risky/flagged tiers
	 * in surcharge mode.  null = no degradation.
	 */
	degradePolicy: DegradePolicy | null;
	inspectTimeoutMs: number;
	bypassPaths: string[];
	promptFields: string[] | null; // null = use client promptFields, then adapter defaults
	surchargeMultipliers: SurchargeMultipliers;
	observeOnly: boolean; // shorthand for mode === 'observe'
};

/**
 * A partial override of TenantPolicy stored on a ProxyClient.
 *
 * `surchargeMultipliers` is intentionally `Partial<SurchargeMultipliers>`
 * here so that operators only need to specify the tiers they want to change.
 * `resolveTenantPolicy` merges this over the defaults.
 */
export type PolicyOverride = Partial<
	Omit<TenantPolicy, "surchargeMultipliers" | "degradePolicy">
> & {
	surchargeMultipliers?: Partial<SurchargeMultipliers>;
	degradePolicy?: Partial<DegradePolicy> | null;
};

export type RoutePolicyRule = {
	id?: string;
	path: string;
	policy?: PolicyOverride;
	requireSecureMode?: boolean;
	outputScan?: "default" | "strict" | "off";
	shadowMode?: boolean;
};

export type ActionBoundaryClass =
	| "standard"
	| "admin"
	| "export"
	| "tool"
	| "webhook"
	| "billing"
	| "auth"
	| "internal";

export type ActionBoundaryVerdict = {
	class: ActionBoundaryClass;
	privileged: boolean;
	requireSecureModeOnPromptInfluence: boolean;
	forceOutputScan: "default" | "strict";
	reason: string;
};

export type ResolvedRoutePolicy = {
	policy: TenantPolicy;
	rule: RoutePolicyRule | null;
	policyVersion: string;
	shadowMode: boolean;
	requireSecureMode: boolean;
	outputScan: "default" | "strict" | "off";
	actionBoundary: ActionBoundaryVerdict;
};

export const DEFAULT_POLICY: TenantPolicy = {
	mode: "block",
	blockOnInjection: true,
	reputationBlockThreshold: -40,
	challengeThreshold: null,
	degradePolicy: null,
	inspectTimeoutMs: Number(process.env.INSPECT_TIMEOUT_MS ?? 350),
	bypassPaths: [],
	promptFields: null,
	surchargeMultipliers: {
		trusted: 1.0,
		questionable: 1.25,
		risky: 1.5,
		flagged: 2.0,
		trapFlagged: 2.5,
	},
	observeOnly: false,
};

const STRICT_SECURITY_MODE = (process.env.STRICT_SECURITY_MODE ?? "0") === "1";
const PRODUCT_TIER_ENV = (
	process.env.SENTINEL_PRODUCT_TIER ?? "enforcement"
).toLowerCase();
export const PRODUCT_TIER_PRESET: ProductTierPreset =
	PRODUCT_TIER_ENV === "insight" ? "insight" : "enforcement";
export const STRICT_SECURITY_MODE_ENABLED = STRICT_SECURITY_MODE;

function basePresetPolicy(): TenantPolicy {
	const base: TenantPolicy = structuredClone(DEFAULT_POLICY);
	if (PRODUCT_TIER_PRESET === "insight") {
		base.mode = "observe";
		base.observeOnly = true;
		base.blockOnInjection = false;
		base.reputationBlockThreshold = -60;
		base.inspectTimeoutMs = Math.min(base.inspectTimeoutMs, 200);
	} else {
		base.mode = "block";
		base.observeOnly = false;
		base.blockOnInjection = true;
		base.reputationBlockThreshold = -40;
	}

	if (STRICT_SECURITY_MODE_ENABLED) {
		base.mode = "block";
		base.observeOnly = false;
		base.blockOnInjection = true;
		base.reputationBlockThreshold = -30;
		base.inspectTimeoutMs = Math.min(base.inspectTimeoutMs, 180);
		base.surchargeMultipliers = {
			trusted: 1.0,
			questionable: 1.3,
			risky: 1.7,
			flagged: 2.2,
			trapFlagged: 2.8,
		};
	}
	return base;
}

export function resolveTenantPolicy(client: ProxyClient): TenantPolicy {
	const override: PolicyOverride = client.policy ?? {};
	return mergeTenantPolicy(basePresetPolicy(), override);
}

function mergeTenantPolicy(
	basePolicy: TenantPolicy,
	override: PolicyOverride,
): TenantPolicy {
	// Build the surcharge multipliers first so the merged object is fully typed.
	// The partial spread is safe: DEFAULT_POLICY provides all required fields and
	// any override keys replace them with concrete numbers.
	const surchargeMultipliers: SurchargeMultipliers = {
		...basePolicy.surchargeMultipliers,
		...(override.surchargeMultipliers ?? {}),
	} as SurchargeMultipliers;

	// degradePolicy: merge partial override if provided, keep base otherwise.
	let degradePolicy: DegradePolicy | null = basePolicy.degradePolicy
		? { ...basePolicy.degradePolicy }
		: null;
	if (override.degradePolicy === null) {
		degradePolicy = null;
	} else if (override.degradePolicy !== undefined) {
		degradePolicy = {
			latencyMs:
				override.degradePolicy.latencyMs ??
				basePolicy.degradePolicy?.latencyMs ??
				0,
			truncateRatio:
				override.degradePolicy.truncateRatio ??
				basePolicy.degradePolicy?.truncateRatio ??
				1,
		};
	}

	const merged: TenantPolicy = {
		...basePolicy,
		...override,
		bypassPaths: override.bypassPaths
			? [...override.bypassPaths]
			: [...basePolicy.bypassPaths],
		promptFields: override.promptFields
			? [...override.promptFields]
			: basePolicy.promptFields
				? [...basePolicy.promptFields]
				: null,
		surchargeMultipliers,
		degradePolicy,
	};

	// observeOnly flag syncs with mode
	if (merged.mode === "observe") merged.observeOnly = true;
	if (merged.observeOnly) merged.mode = "observe";

	// challengeThreshold must be ≥ reputationBlockThreshold (or null)
	if (
		merged.challengeThreshold !== null &&
		merged.challengeThreshold < merged.reputationBlockThreshold
	) {
		merged.challengeThreshold = merged.reputationBlockThreshold;
	}

	return merged;
}

export function policyVersion(
	policy: TenantPolicy,
	routeRule?: RoutePolicyRule | null,
): string {
	const base = `mode:${policy.mode}|thr:${policy.reputationBlockThreshold}|to:${policy.inspectTimeoutMs}`;
	if (!routeRule) return base;
	return `${base}|route:${routeRule.id ?? routeRule.path}|shadow:${routeRule.shadowMode ? "1" : "0"}|secure:${routeRule.requireSecureMode ? "1" : "0"}|output:${routeRule.outputScan ?? "default"}`;
}

function normalizeRouteRulePath(rulePath: string): string {
	return rulePath.startsWith("/") ? rulePath : `/${rulePath}`;
}

function routeRuleMatches(path: string, rulePath: string): boolean {
	const normalized = normalizeRouteRulePath(rulePath);
	if (normalized.endsWith("/*")) {
		const prefix = normalized.slice(0, -1);
		return path.startsWith(prefix);
	}
	return path === normalized;
}

function routeRuleSpecificity(path: string, rulePath: string): number {
	const normalized = normalizeRouteRulePath(rulePath);
	if (!routeRuleMatches(path, normalized)) return -1;
	if (normalized.endsWith("/*")) {
		return normalized.length - 2;
	}
	return normalized.length + 10_000;
}

function bestMatchingRouteRule(
	path: string,
	rules: RoutePolicyRule[] | undefined,
): RoutePolicyRule | null {
	let best: RoutePolicyRule | null = null;
	let bestScore = -1;
	for (const rule of rules ?? []) {
		const score = routeRuleSpecificity(path, rule.path);
		if (score > bestScore) {
			best = rule;
			bestScore = score;
		}
	}
	return best;
}

export function classifyActionBoundary(path: string): ActionBoundaryVerdict {
	const normalized = normalizeRouteRulePath(path).toLowerCase();
	const firstSegment = normalized.split("/").filter(Boolean)[0] ?? "";
	const has = (rx: RegExp) => rx.test(normalized);

	let boundaryClass: ActionBoundaryClass = "standard";
	let reason = "standard API route";
	if (has(/^\/(?:admin|v\d+\/admin|api\/admin)(?:\/|$)/)) {
		boundaryClass = "admin";
		reason = "administrative route";
	} else if (has(/^\/(?:internal|debug|config|settings|system)(?:\/|$)/)) {
		boundaryClass = "internal";
		reason = "internal/control-plane route";
	} else if (
		has(/^\/(?:export|exports|download|downloads|files|reports)(?:\/|$)/)
	) {
		boundaryClass = "export";
		reason = "data export/download route";
	} else if (
		has(
			/^\/(?:tools?|actions?|functions?|runs?|workflows?|invoke|execute)(?:\/|$)/,
		)
	) {
		boundaryClass = "tool";
		reason = "tool/action execution route";
	} else if (has(/^\/(?:webhooks?|callbacks?|integrations?)(?:\/|$)/)) {
		boundaryClass = "webhook";
		reason = "external integration route";
	} else if (
		has(/^\/(?:billing|payments?|checkout|invoices?|subscriptions?)(?:\/|$)/)
	) {
		boundaryClass = "billing";
		reason = "billing/payment route";
	} else if (
		firstSegment === "auth" ||
		has(/^\/(?:oauth|token|tokens|login|sessions?|keys|api-keys)(?:\/|$)/)
	) {
		boundaryClass = "auth";
		reason = "auth/token route";
	}

	const privileged = boundaryClass !== "standard";
	return {
		class: boundaryClass,
		privileged,
		requireSecureModeOnPromptInfluence: privileged,
		forceOutputScan:
			boundaryClass === "admin" ||
			boundaryClass === "internal" ||
			boundaryClass === "export" ||
			boundaryClass === "tool"
				? "strict"
				: "default",
		reason,
	};
}

function cloneTenantPolicy(policy: TenantPolicy): TenantPolicy {
	return {
		...policy,
		bypassPaths: [...policy.bypassPaths],
		promptFields: policy.promptFields ? [...policy.promptFields] : null,
		surchargeMultipliers: { ...policy.surchargeMultipliers },
		degradePolicy: policy.degradePolicy ? { ...policy.degradePolicy } : null,
	};
}

export function resolveRoutePolicy(
	client: ProxyClient,
	reqPath: string,
): ResolvedRoutePolicy {
	const base = resolveTenantPolicy(client);
	const rule = bestMatchingRouteRule(reqPath, client.routePolicies);
	const policy = rule?.policy
		? mergeTenantPolicy(base, rule.policy)
		: cloneTenantPolicy(base);
	const actionBoundary = classifyActionBoundary(reqPath);
	if (rule?.shadowMode) {
		policy.mode = "observe";
		policy.observeOnly = true;
	}
	const outputScan = rule?.outputScan ?? actionBoundary.forceOutputScan;
	const version = `${policyVersion(policy, rule)}|boundary:${actionBoundary.class}|boundarySecure:${actionBoundary.requireSecureModeOnPromptInfluence ? "1" : "0"}|boundaryOutput:${outputScan}`;
	return {
		policy,
		rule,
		policyVersion: version,
		shadowMode: !!rule?.shadowMode || policy.observeOnly,
		requireSecureMode: !!rule?.requireSecureMode,
		outputScan,
		actionBoundary,
	};
}

// ─── Decision helpers ─────────────────────────────────────────────────────────

export function pathBypassed(path: string, policy: TenantPolicy): boolean {
	return policy.bypassPaths.some((prefixRaw) => {
		const prefix = prefixRaw.startsWith("/") ? prefixRaw : `/${prefixRaw}`;
		return path === prefix || path.startsWith(`${prefix}/`);
	});
}

export function shouldBlockInjection(policy: TenantPolicy): boolean {
	return (
		!policy.observeOnly && policy.blockOnInjection && policy.mode === "block"
	);
}

export function shouldBlockReputation(
	policy: TenantPolicy,
	score: number,
): boolean {
	return (
		!policy.observeOnly &&
		policy.mode === "block" &&
		score <= policy.reputationBlockThreshold
	);
}

/** Resolve effective prompt fields: policy override → client config → global defaults. */
export function effectivePromptFields(
	client: ProxyClient,
	policy: TenantPolicy,
): string[] {
	if (policy.promptFields && policy.promptFields.length > 0)
		return policy.promptFields;
	if (client.promptFields && client.promptFields.length > 0)
		return client.promptFields;
	return providerAdapterPromptFields(normalizeProviderAdapter(client.adapter));
}

/**
 * Returns true when the score falls in the challenge zone:
 *   challengeThreshold ≤ score < reputationBlockThreshold
 *
 * In challenge mode the proxy lets the request through but degrades it and
 * issues a `challenge` trust receipt so the caller can take remedial action.
 */
export function shouldChallenge(policy: TenantPolicy, score: number): boolean {
	if (policy.observeOnly) return false;
	if (policy.challengeThreshold === null) return false;
	return (
		score > policy.reputationBlockThreshold &&
		score <= policy.challengeThreshold
	);
}

/**
 * Returns the effective DegradePolicy for this request.
 *
 * Degradation applies to:
 *   - Requests in the challenge zone (score between challengeThreshold and block threshold)
 *   - Risky / flagged tier requests in surcharge or observe mode when a degradePolicy is set
 *
 * Returns null when no degradation should be applied.
 */
export function effectiveDegradePolicy(
	policy: TenantPolicy,
	inChallengeZone: boolean,
): DegradePolicy | null {
	if (!policy.degradePolicy) return null;
	if (inChallengeZone) return policy.degradePolicy;
	// Also degrade risky/flagged tiers in non-block mode
	if (policy.mode !== "block") return policy.degradePolicy;
	return null;
}
