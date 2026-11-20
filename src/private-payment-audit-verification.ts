import { createHash, createPublicKey, verify } from "node:crypto";
import type { IndependentAuditEvidence } from "./private-payment-audits.js";
import type { PrivatePaymentHash } from "./private-payment-crypto.js";
import {
	PRIVATE_PAYMENT_LAUNCH_EVIDENCE,
	type PrivatePaymentLaunchEvidence,
} from "./private-payments.js";

export type SignedIndependentAuditReport = {
	version: "private-payment-independent-audit-v1";
	kind: PrivatePaymentLaunchEvidence;
	organizationId: string;
	auditorOrganizationId: string;
	auditorPrincipalId: string;
	auditorKeyId: string;
	artifactHash: PrivatePaymentHash;
	status: "ACCEPTED" | "REJECTED" | "REVOKED";
	unresolvedCriticalFindings: number;
	unresolvedHighFindings: number;
	issuedAt: string;
	expiresAt?: string;
	signatureBase64Url: string;
};

export type TrustedIndependentAuditorKey = {
	auditorOrganizationId: string;
	auditorPrincipalId: string;
	auditorKeyId: string;
	publicKeyPem: string;
	status: "ACTIVE" | "REVOKED";
	validFrom: string;
	validUntil?: string;
};

export function canonicalIndependentAuditReport(
	report: Omit<SignedIndependentAuditReport, "signatureBase64Url">,
): string {
	return JSON.stringify({
		version: report.version,
		kind: report.kind,
		organizationId: report.organizationId,
		auditorOrganizationId: report.auditorOrganizationId,
		auditorPrincipalId: report.auditorPrincipalId,
		auditorKeyId: report.auditorKeyId,
		artifactHash: report.artifactHash,
		status: report.status,
		unresolvedCriticalFindings: report.unresolvedCriticalFindings,
		unresolvedHighFindings: report.unresolvedHighFindings,
		issuedAt: report.issuedAt,
		expiresAt: report.expiresAt ?? null,
	});
}

function timestamp(value: string, field: string): number {
	if (
		!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value) ||
		!Number.isFinite(Date.parse(value))
	)
		throw new Error(`${field} must be a canonical UTC ISO timestamp`);
	return Date.parse(value);
}

function assertIdentifier(value: string, field: string): void {
	const containsControlCharacter = [...value].some((character) => {
		const codePoint = character.codePointAt(0);
		return codePoint !== undefined && (codePoint <= 31 || codePoint === 127);
	});
	if (
		value !== value.trim() ||
		value.length < 1 ||
		value.length > 200 ||
		containsControlCharacter
	)
		throw new Error(`${field} is invalid`);
}

function assertHash(value: string, field: string): void {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

export function verifyIndependentAuditReport(input: {
	report: SignedIndependentAuditReport;
	trustedAuditorKey: TrustedIndependentAuditorKey;
	expectedOrganizationId: string;
	verifiedAt: string;
}): IndependentAuditEvidence {
	const { report } = input;
	const trusted = input.trustedAuditorKey;
	if (report.version !== "private-payment-independent-audit-v1")
		throw new Error("Independent audit report version is unsupported");
	if (!PRIVATE_PAYMENT_LAUNCH_EVIDENCE.includes(report.kind))
		throw new Error("Independent audit report kind is unsupported");
	assertIdentifier(input.expectedOrganizationId, "expectedOrganizationId");
	assertIdentifier(report.organizationId, "organizationId");
	assertIdentifier(report.auditorOrganizationId, "auditorOrganizationId");
	assertIdentifier(report.auditorPrincipalId, "auditorPrincipalId");
	assertIdentifier(report.auditorKeyId, "auditorKeyId");
	if (report.organizationId !== input.expectedOrganizationId)
		throw new Error("Independent audit report organization does not match");
	if (report.auditorOrganizationId === report.organizationId)
		throw new Error(
			"Independent auditor organization must differ from the operator",
		);
	if (
		report.auditorOrganizationId !== trusted.auditorOrganizationId ||
		report.auditorPrincipalId !== trusted.auditorPrincipalId ||
		report.auditorKeyId !== trusted.auditorKeyId
	)
		throw new Error(
			"Independent audit report signer does not match the trusted auditor key",
		);
	if (trusted.status !== "ACTIVE")
		throw new Error("Independent auditor signing key is not active");
	if (!trusted.publicKeyPem.trim())
		throw new Error("Independent auditor public key is required");
	assertHash(report.artifactHash, "artifactHash");
	const verifiedAt = timestamp(input.verifiedAt, "verifiedAt");
	const issuedAt = timestamp(report.issuedAt, "issuedAt");
	const expiresAt = report.expiresAt
		? timestamp(report.expiresAt, "expiresAt")
		: undefined;
	const keyValidFrom = timestamp(
		trusted.validFrom,
		"trustedAuditorKey.validFrom",
	);
	const keyValidUntil = trusted.validUntil
		? timestamp(trusted.validUntil, "trustedAuditorKey.validUntil")
		: undefined;
	if (
		issuedAt > verifiedAt ||
		(expiresAt !== undefined && expiresAt <= verifiedAt)
	)
		throw new Error("Independent audit report validity period is invalid");
	if (
		issuedAt < keyValidFrom ||
		verifiedAt < keyValidFrom ||
		(keyValidUntil !== undefined &&
			(issuedAt >= keyValidUntil || verifiedAt >= keyValidUntil))
	)
		throw new Error("Independent auditor key is outside its validity period");
	if (
		!Number.isSafeInteger(report.unresolvedCriticalFindings) ||
		!Number.isSafeInteger(report.unresolvedHighFindings) ||
		report.unresolvedCriticalFindings < 0 ||
		report.unresolvedHighFindings < 0
	)
		throw new Error("Independent audit finding counts are invalid");
	if (!/^[A-Za-z0-9_-]{86}$/.test(report.signatureBase64Url))
		throw new Error("Independent audit signature encoding is invalid");
	const signature = Buffer.from(report.signatureBase64Url, "base64url");
	if (
		signature.length !== 64 ||
		signature.toString("base64url") !== report.signatureBase64Url
	)
		throw new Error("Independent audit signature must be Ed25519");
	let publicKey: ReturnType<typeof createPublicKey>;
	try {
		publicKey = createPublicKey(trusted.publicKeyPem);
	} catch {
		throw new Error("Independent auditor public key is invalid");
	}
	if (publicKey.asymmetricKeyType !== "ed25519")
		throw new Error("Independent auditor public key must be Ed25519");
	const payload = canonicalIndependentAuditReport(report);
	if (!verify(null, Buffer.from(payload, "utf8"), publicKey, signature))
		throw new Error("Independent audit report signature verification failed");
	const publicKeyDer = publicKey.export({ type: "spki", format: "der" });
	const auditorPublicKeyHash = `sha256:${createHash("sha256")
		.update(publicKeyDer)
		.digest("hex")}` as const;
	const reportSignatureHash = `sha256:${createHash("sha256")
		.update(signature)
		.digest("hex")}` as const;
	return {
		kind: report.kind,
		organizationId: report.organizationId,
		auditorOrganizationId: report.auditorOrganizationId,
		auditorPrincipalId: report.auditorPrincipalId,
		auditorKeyId: report.auditorKeyId,
		auditorPublicKeyHash,
		artifactHash: report.artifactHash,
		reportSignatureHash,
		signatureVerified: true,
		status: report.status,
		unresolvedCriticalFindings: report.unresolvedCriticalFindings,
		unresolvedHighFindings: report.unresolvedHighFindings,
		issuedAt: report.issuedAt,
		...(report.expiresAt ? { expiresAt: report.expiresAt } : {}),
	};
}
