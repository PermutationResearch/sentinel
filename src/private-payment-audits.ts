import type { PrivatePaymentHash } from "./private-payment-crypto.js";
import type { PrivatePaymentLaunchEvidence } from "./private-payments.js";
import { PRIVATE_PAYMENT_LAUNCH_EVIDENCE } from "./private-payments.js";

export type IndependentAuditEvidence = {
	kind: PrivatePaymentLaunchEvidence;
	organizationId: string;
	auditorOrganizationId: string;
	auditorPrincipalId: string;
	auditorKeyId?: string;
	auditorPublicKeyHash?: PrivatePaymentHash;
	artifactHash: PrivatePaymentHash;
	reportSignatureHash: PrivatePaymentHash;
	signatureVerified: boolean;
	status: "ACCEPTED" | "REJECTED" | "REVOKED";
	unresolvedCriticalFindings: number;
	unresolvedHighFindings: number;
	issuedAt: string;
	expiresAt?: string;
};

export type PrivatePaymentAuditGate = {
	kind: PrivatePaymentLaunchEvidence;
	status: "MISSING" | "FAILED" | "READY";
	reason: string;
	evidence?: IndependentAuditEvidence;
};

function isNormalizedHash(value: string): boolean {
	return /^sha256:[a-f0-9]{64}$/.test(value);
}

export function evaluateIndependentPrivatePaymentAudits(input: {
	organizationId: string;
	evidence: readonly IndependentAuditEvidence[];
	now: string;
}): {
	allIndependentAuditsReady: boolean;
	gates: PrivatePaymentAuditGate[];
	liveSettlementEnabled: false;
	fundingAuthority: "none";
} {
	const now = Date.parse(input.now);
	if (!Number.isFinite(now))
		throw new Error("Audit evaluation time must be an ISO timestamp");
	const gates = PRIVATE_PAYMENT_LAUNCH_EVIDENCE.map(
		(kind): PrivatePaymentAuditGate => {
			const candidates = input.evidence
				.filter(
					(record) =>
						record.organizationId === input.organizationId &&
						record.kind === kind,
				)
				.sort(
					(left, right) =>
						Date.parse(right.issuedAt) - Date.parse(left.issuedAt),
				);
			const record = candidates[0];
			if (!record)
				return {
					kind,
					status: "MISSING",
					reason: "Independent evidence has not been accepted",
				};
			if (
				!isNormalizedHash(record.artifactHash) ||
				!isNormalizedHash(record.reportSignatureHash)
			)
				return {
					kind,
					status: "FAILED",
					reason: "Audit artifact or report-signature hash is invalid",
					evidence: record,
				};
			if (record.signatureVerified !== true)
				return {
					kind,
					status: "FAILED",
					reason: "Auditor report signature was not cryptographically verified",
					evidence: record,
				};
			if (!record.auditorPrincipalId.trim())
				return {
					kind,
					status: "FAILED",
					reason: "Authenticated auditor principal is missing",
					evidence: record,
				};
			if (
				!record.auditorOrganizationId.trim() ||
				!record.auditorKeyId?.trim() ||
				!record.auditorPublicKeyHash
			)
				return {
					kind,
					status: "FAILED",
					reason:
						"Trusted auditor identity and signing-key binding are missing",
					evidence: record,
				};
			if (!isNormalizedHash(record.auditorPublicKeyHash))
				return {
					kind,
					status: "FAILED",
					reason: "Trusted auditor public-key hash is invalid",
					evidence: record,
				};
			const issuedAt = Date.parse(record.issuedAt);
			if (!Number.isFinite(issuedAt) || issuedAt > now)
				return {
					kind,
					status: "FAILED",
					reason: "Audit issue time is invalid or in the future",
					evidence: record,
				};
			if (record.auditorOrganizationId === record.organizationId)
				return {
					kind,
					status: "FAILED",
					reason: "Auditor must be independent from the operator",
					evidence: record,
				};
			if (record.status !== "ACCEPTED")
				return {
					kind,
					status: "FAILED",
					reason: `Audit evidence is ${record.status.toLowerCase()}`,
					evidence: record,
				};
			if (
				!Number.isSafeInteger(record.unresolvedCriticalFindings) ||
				!Number.isSafeInteger(record.unresolvedHighFindings) ||
				record.unresolvedCriticalFindings < 0 ||
				record.unresolvedHighFindings < 0
			)
				return {
					kind,
					status: "FAILED",
					reason: "Audit finding counts are invalid",
					evidence: record,
				};
			if (
				record.unresolvedCriticalFindings > 0 ||
				record.unresolvedHighFindings > 0
			)
				return {
					kind,
					status: "FAILED",
					reason: "Critical or high findings remain unresolved",
					evidence: record,
				};
			if (
				record.expiresAt &&
				(!Number.isFinite(Date.parse(record.expiresAt)) ||
					Date.parse(record.expiresAt) <= now)
			)
				return {
					kind,
					status: "FAILED",
					reason: "Audit evidence expired",
					evidence: record,
				};
			return {
				kind,
				status: "READY",
				reason: "Independent signed evidence is current",
				evidence: record,
			};
		},
	);
	return {
		allIndependentAuditsReady: gates.every((gate) => gate.status === "READY"),
		gates,
		liveSettlementEnabled: false,
		fundingAuthority: "none",
	};
}
