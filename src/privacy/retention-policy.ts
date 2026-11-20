import type { RetentionBasis } from "./data-inventory.js";

export type LegalRetentionScheduleId =
	| "security_receipts"
	| "agent_trust"
	| "privacy_requests_and_disputes"
	| "custody_evidence"
	| "custody_governance"
	| "compliance_cases"
	| "lending_records"
	| "credit_model_governance"
	| "operations_and_reviews"
	| "payment_records";

export type RetentionSchedule = {
	id: LegalRetentionScheduleId;
	owner: "security" | "privacy" | "legal" | "compliance" | "finance";
	defaultDays: number;
	reviewEveryDays: number;
	terminalAction:
		| "delete"
		| "crypto_shred_then_delete"
		| "aggregate_then_delete";
	requiresJurisdictionalCounsel: boolean;
};

/**
 * Operational defaults, not legal conclusions. A jurisdiction-specific,
 * dual-approved schedule may shorten or extend them. A legal hold pauses the
 * terminal action for the exact records in scope and must never silently become
 * an indefinite dataset-wide hold.
 */
export const RETENTION_SCHEDULES: Readonly<
	Record<LegalRetentionScheduleId, RetentionSchedule>
> = {
	security_receipts: {
		id: "security_receipts",
		owner: "security",
		defaultDays: 730,
		reviewEveryDays: 180,
		terminalAction: "aggregate_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	agent_trust: {
		id: "agent_trust",
		owner: "security",
		defaultDays: 365,
		reviewEveryDays: 90,
		terminalAction: "aggregate_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	privacy_requests_and_disputes: {
		id: "privacy_requests_and_disputes",
		owner: "privacy",
		defaultDays: 2190,
		reviewEveryDays: 180,
		terminalAction: "crypto_shred_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	custody_evidence: {
		id: "custody_evidence",
		owner: "legal",
		defaultDays: 2555,
		reviewEveryDays: 365,
		terminalAction: "crypto_shred_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	custody_governance: {
		id: "custody_governance",
		owner: "legal",
		defaultDays: 2555,
		reviewEveryDays: 365,
		terminalAction: "aggregate_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	compliance_cases: {
		id: "compliance_cases",
		owner: "compliance",
		defaultDays: 2555,
		reviewEveryDays: 365,
		terminalAction: "crypto_shred_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	lending_records: {
		id: "lending_records",
		owner: "finance",
		defaultDays: 2555,
		reviewEveryDays: 365,
		terminalAction: "crypto_shred_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	credit_model_governance: {
		id: "credit_model_governance",
		owner: "compliance",
		defaultDays: 2555,
		reviewEveryDays: 180,
		terminalAction: "aggregate_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	operations_and_reviews: {
		id: "operations_and_reviews",
		owner: "security",
		defaultDays: 730,
		reviewEveryDays: 180,
		terminalAction: "aggregate_then_delete",
		requiresJurisdictionalCounsel: true,
	},
	payment_records: {
		id: "payment_records",
		owner: "finance",
		defaultDays: 2555,
		reviewEveryDays: 365,
		terminalAction: "crypto_shred_then_delete",
		requiresJurisdictionalCounsel: true,
	},
};

export function resolveRetentionSchedule(
	basis: RetentionBasis,
): RetentionSchedule | undefined {
	if (basis.kind !== "legal_schedule") return undefined;
	const schedule =
		RETENTION_SCHEDULES[basis.scheduleId as LegalRetentionScheduleId];
	if (!schedule)
		throw new Error(`Undefined legal retention schedule: ${basis.scheduleId}`);
	return schedule;
}
