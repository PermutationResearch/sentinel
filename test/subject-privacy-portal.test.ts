import assert from "node:assert/strict";
import test from "node:test";
import { renderSubjectPrivacyPortal } from "../src/console/privacy-portal.js";
import {
	SUBJECT_RIGHTS_POSTGRES_DDL,
	type SubjectPrivacySnapshot,
} from "../src/privacy/subject-rights.js";

const now = new Date().toISOString();
const later = new Date(Date.now() + 30 * 86_400_000).toISOString();
const subjectRef = `psr1_1_${"A".repeat(43)}`;

function snapshot(): SubjectPrivacySnapshot {
	return {
		organizationId: "org_privacy_alpha",
		principalId: "user:subject-one",
		bindings: [
			{
				bindingId: "binding-1",
				organizationId: "org_privacy_alpha",
				subjectRef,
				subjectPrincipalId: "user:subject-one",
				verificationClaimId: "00000000-0000-0000-0000-000000000001",
				authorizationRefHash: `sha256:${"a".repeat(64)}`,
				issuedBy: "user:compliance-one",
				approvedBy: "user:compliance-two",
				status: "active",
				createdAt: now,
				approvedAt: now,
			},
		],
		requests: [
			{
				requestId: "00000000-0000-0000-0000-000000000002",
				organizationId: "org_privacy_alpha",
				subjectRef,
				subjectPrincipalId: "user:subject-one",
				requestType: "credit_decision_dispute",
				targetType: "decision",
				targetRefHash: `sha256:${"b".repeat(64)}`,
				status: "in_review",
				dueAt: later,
				submittedAt: now,
				submittedBy: "user:subject-one",
				updatedAt: now,
			},
		],
		events: [
			{
				eventId: "event-1",
				organizationId: "org_privacy_alpha",
				requestId: "00000000-0000-0000-0000-000000000002",
				subjectPrincipalId: "user:subject-one",
				toStatus: "submitted",
				actorPrincipalId: "user:subject-one",
				reasonCode: "SUBJECT_REQUEST_SUBMITTED",
				eventHash: `sha256:${"c".repeat(64)}`,
				createdAt: now,
			},
		],
		disclosures: [
			{
				receiptId: "receipt-1",
				evidenceId: "ev1_00000000-0000-0000-0000-000000000003",
				purpose: "credit_underwriting",
				operation: "read",
				principalId: "user:underwriter",
				legalBasis: "contract",
				decidedAt: now,
				receiptHash: `sha256:${"d".repeat(64)}`,
			},
		],
		claims: [
			{
				claimId: "00000000-0000-0000-0000-000000000001",
				claimType: "identity.kyc.satisfied.v1",
				purpose: "credit_underwriting",
				issuerId: "reputation-api:claims",
				issuedAt: now,
				expiresAt: later,
				revoked: false,
			},
		],
	};
}

test("subject portal presents rights, disclosures, claims, and an auditable timeline", () => {
	const html = renderSubjectPrivacyPortal(snapshot());
	assert.match(html, /Your data, with a visible chain of custody/);
	assert.match(html, /Exercise a right/);
	assert.match(html, /Dispute a credit decision/);
	assert.match(html, /Disclosure record/);
	assert.match(html, /user:underwriter/);
	assert.match(html, /identity kyc satisfied v1/);
	assert.match(html, /subject request submitted/i);
	assert.match(html, /prefers-reduced-motion:reduce/);
	assert.match(html, /prefers-reduced-transparency:reduce/);
	assert.match(html, /transform:scale\(\.96\)/);
	assert.doesNotMatch(html, /transition:\s*all/);
	assert.doesNotMatch(html, /linear-gradient|radial-gradient/);
});

test("unbound accounts fail closed without exposing another subject record", () => {
	const empty = snapshot();
	empty.bindings = [];
	empty.requests = [];
	empty.events = [];
	empty.disclosures = [];
	empty.claims = [];
	const html = renderSubjectPrivacyPortal(empty);
	assert.match(html, /not yet linked to a verified subject identity/);
	assert.doesNotMatch(html, /Submit tracked request/);
});

test("subject rights schema is tenant-scoped, dual-approved, and append-only", () => {
	assert.match(SUBJECT_RIGHTS_POSTGRES_DDL, /organization_id TEXT NOT NULL/);
	assert.match(SUBJECT_RIGHTS_POSTGRES_DDL, /approved_by<>issued_by/);
	assert.match(SUBJECT_RIGHTS_POSTGRES_DDL, /FORCE ROW LEVEL SECURITY/);
	assert.match(SUBJECT_RIGHTS_POSTGRES_DDL, /subject and scope are immutable/);
	assert.match(SUBJECT_RIGHTS_POSTGRES_DDL, /audit records are append-only/);
	assert.match(SUBJECT_RIGHTS_POSTGRES_DDL, /ON DELETE RESTRICT/);
});
