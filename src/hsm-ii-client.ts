/**
 * hsm-ii-client.ts — Fire-and-forget emitter for the HSM-II Company OS sentinel API.
 *
 * All calls are non-blocking. A failure (network, auth, HSM-II down) is logged
 * as a warning but NEVER propagates — Sentinel operations must never stall on
 * an analytics write.
 *
 * Config (env):
 *   HSM_II_BASE_URL   — e.g. "https://company-os.internal"  (required to enable)
 *   HSM_II_API_KEY    — Bearer token for the company OS API   (required to enable)
 *   HSM_II_COMPANY_ID — Fallback company ID when not passed per-call
 */

import { logger } from "./logger.js";

const HSM_II_BASE = (process.env.HSM_II_BASE_URL ?? "").replace(/\/$/, "");
const HSM_II_API_KEY = process.env.HSM_II_API_KEY ?? "";
const HSM_II_COMPANY_ID = process.env.HSM_II_COMPANY_ID ?? "";
const HSM_II_PRINCIPAL_TOKEN = process.env.HSM_II_PRINCIPAL_TOKEN ?? "";

const enabled = Boolean(
	HSM_II_BASE && HSM_II_API_KEY && HSM_II_PRINCIPAL_TOKEN,
);
const HSM_II_TIMEOUT_MS = Math.max(
	500,
	Number(process.env.HSM_II_TIMEOUT_MS ?? 2_000),
);

// ─── Event types (mirror the Rust tagged union in company_os/sentinel.rs) ─────

export type PolicyDiffEntry = {
	field: string;
	from: unknown;
	to: unknown;
};

export type HsmEvent =
	| {
			event_type: "pattern_detected";
			company_id: string;
			pattern_type: string;
			fingerprint: string;
			confidence?: number;
			raw?: Record<string, unknown>;
	  }
	| {
			event_type: "pattern_resolved";
			company_id: string;
			pattern_type: string;
			fingerprint: string;
			resolved_by: PolicyDiffEntry[];
			do_not_revert?: boolean;
			raw?: Record<string, unknown>;
	  }
	| {
			event_type: "policy_changed";
			company_id: string;
			diff: PolicyDiffEntry[];
			changed_by: string;
			policy_before: Record<string, never>;
			policy_after: Record<string, never>;
			rationale?: string;
			pattern_ids?: string[];
			do_not_revert?: boolean;
	  }
	| {
			event_type: "bandit_status";
			company_id: string;
			oscillating: boolean;
			arm_variance: number;
	  };

// ─── Emitter ──────────────────────────────────────────────────────────────────

/**
 * Emit an event to HSM-II. Returns immediately — the fetch runs in the
 * background. If HSM_II_BASE_URL or HSM_II_API_KEY are not set, this is a
 * no-op so callers don't need to guard.
 */
export function emitHsmEvent(event: HsmEvent): void {
	if (!enabled) return;

	const url = `${HSM_II_BASE}/api/company/companies/${encodeURIComponent(event.company_id)}/sentinel/events`;
	const { company_id: companyId, ...payload } = event;
	fetch(url, {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Authorization: `Bearer ${HSM_II_API_KEY}`,
			"x-hsm-principal-token": HSM_II_PRINCIPAL_TOKEN,
			"x-hsm-principal-company-id": companyId,
		},
		body: JSON.stringify(payload),
		signal: AbortSignal.timeout(HSM_II_TIMEOUT_MS),
	}).catch((e: unknown) => {
		logger.warn(
			{ err: e instanceof Error ? e.message : String(e) },
			"HSM-II event emit failed",
		);
	});
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/**
 * Produce a flat [{field, from, to}] diff between two policy override objects.
 * Handles one level of nesting for surchargeMultipliers and degradePolicy.
 */
export function diffPolicy(
	before: Record<string, unknown> | null | undefined,
	after: Record<string, unknown> | null | undefined,
): PolicyDiffEntry[] {
	const a = before ?? {};
	const b = after ?? {};
	const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
	const diff: PolicyDiffEntry[] = [];

	for (const key of keys) {
		const av = a[key];
		const bv = b[key];

		// One-level deep expand for known nested objects
		if (
			(key === "surchargeMultipliers" || key === "degradePolicy") &&
			(typeof av === "object" || typeof bv === "object")
		) {
			const ao = (av ?? {}) as Record<string, unknown>;
			const bo = (bv ?? {}) as Record<string, unknown>;
			const subkeys = new Set([...Object.keys(ao), ...Object.keys(bo)]);
			for (const sk of subkeys) {
				if (ao[sk] !== bo[sk]) {
					diff.push({ field: `${key}.${sk}`, from: ao[sk], to: bo[sk] });
				}
			}
			continue;
		}

		if (JSON.stringify(av) !== JSON.stringify(bv)) {
			diff.push({ field: key, from: av, to: bv });
		}
	}

	return diff;
}

/** Resolve company ID: prefer explicit arg, then env fallback. */
export function resolveCompanyId(clientId: string): string {
	return HSM_II_COMPANY_ID || clientId;
}
