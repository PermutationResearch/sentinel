import { randomUUID } from "node:crypto";
import type { AgentCreditSecurityAssessment } from "./agent-credit-security.js";
import { toComplianceSubjectReference } from "./custody-compliance.js";
import {
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import {
	derivePairwiseSubjectReference,
	isPairwiseSubjectReference,
	verifyPairwiseSubjectReference,
} from "./privacy/subject-reference.js";

export const COMMITTEE_ROLES = [
	"credit_officer",
	"risk_officer",
	"compliance_officer",
	"security_officer",
	"operations_officer",
] as const;
export type CommitteeRole = (typeof COMMITTEE_ROLES)[number];

export type CommitteeApproval = {
	approvalId: string;
	role: CommitteeRole;
	actorRef: string;
	decision: "approve" | "reject";
	notes?: string;
	createdAt: string;
};

export type CreditProposal = {
	proposalId: string;
	organizationId: string;
	assetId: string;
	borrowerRef: string;
	borrowerComplianceRefHash: string;
	beneficialOwnerComplianceRefHashes: string[];
	borrowerType: "business" | "individual" | "agent";
	borrowerAgentId?: number;
	securityClientId?: string;
	securityAssessment?: AgentCreditSecurityAssessment;
	requestedPrincipalCents: number;
	aprBps: number;
	originationFeeCents: number;
	scheduledPaymentCount: number;
	currency: string;
	durationDays: number;
	jurisdiction: string;
	underwritingPolicyId?: string;
	underwritingPolicyVersion?: string;
	proposedBy: string;
	status: "pending" | "approved" | "rejected" | "expired";
	approvals: CommitteeApproval[];
	expiresAt: string;
	createdAt: string;
	updatedAt: string;
};

type GovernanceDb = { proposals: CreditProposal[] };
const EMPTY_DB: GovernanceDb = { proposals: [] };

function file(): string {
	return (
		process.env.CUSTODY_GOVERNANCE_FILE ?? "./data/custody-governance.json"
	);
}

export class GovernanceConflictError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "GovernanceConflictError";
	}
}

const CREDIT_SUBJECT_CONTEXT = "credit_underwriting";

function refreshExpiry(proposal: CreditProposal): CreditProposal {
	if (
		proposal.status === "pending" &&
		Date.parse(proposal.expiresAt) <= Date.now()
	)
		proposal.status = "expired";
	return proposal;
}

export async function createCreditProposal(
	input: Omit<
		CreditProposal,
		"proposalId" | "status" | "approvals" | "createdAt" | "updatedAt"
	>,
): Promise<CreditProposal> {
	if (
		!input.organizationId ||
		!Number.isSafeInteger(input.requestedPrincipalCents) ||
		input.requestedPrincipalCents <= 0 ||
		!Number.isSafeInteger(input.aprBps) ||
		input.aprBps < 0 ||
		!Number.isSafeInteger(input.durationDays) ||
		input.durationDays <= 0 ||
		!Number.isSafeInteger(input.originationFeeCents) ||
		input.originationFeeCents < 0 ||
		input.originationFeeCents > input.requestedPrincipalCents / 10 ||
		!Number.isSafeInteger(input.scheduledPaymentCount) ||
		input.scheduledPaymentCount <= 0 ||
		input.scheduledPaymentCount > input.durationDays ||
		!/^[A-Z]{3,8}$/.test(input.currency) ||
		Date.parse(input.expiresAt) <= Date.now()
	)
		throw new GovernanceConflictError(
			"Credit proposal contains invalid or expired binding economic terms",
		);
	if (input.borrowerType === "agent" && !input.securityAssessment)
		throw new GovernanceConflictError(
			"Agent borrowers require an agent-security assessment",
		);
	if (input.securityAssessment?.decision === "block")
		throw new GovernanceConflictError(
			"Blocked agent-security posture cannot enter credit committee",
		);
	return withFileLock(file(), () => {
		const db = readJsonFile<GovernanceDb>(file(), EMPTY_DB);
		const createdAt = new Date().toISOString();
		const proposal: CreditProposal = {
			...input,
			borrowerRef: derivePairwiseSubjectReference({
				organizationId: input.organizationId,
				context: CREDIT_SUBJECT_CONTEXT,
				subjectId: input.borrowerRef,
			}),
			borrowerComplianceRefHash: toComplianceSubjectReference(
				input.organizationId,
				input.borrowerComplianceRefHash,
			),
			beneficialOwnerComplianceRefHashes:
				input.beneficialOwnerComplianceRefHashes.map((subjectRef) =>
					toComplianceSubjectReference(input.organizationId, subjectRef),
				),
			proposalId: `proposal_${randomUUID()}`,
			status: "pending",
			approvals: [],
			createdAt,
			updatedAt: createdAt,
		};
		db.proposals.push(proposal);
		writeJsonFileAtomic(file(), db);
		return proposal;
	});
}

export async function decideCreditProposal(
	proposalId: string,
	input: Omit<CommitteeApproval, "approvalId" | "createdAt">,
): Promise<CreditProposal> {
	return withFileLock(file(), () => {
		const db = readJsonFile<GovernanceDb>(file(), EMPTY_DB);
		const proposal = db.proposals.find(
			(candidate) => candidate.proposalId === proposalId,
		);
		if (!proposal)
			throw new GovernanceConflictError("Credit proposal not found");
		refreshExpiry(proposal);
		if (proposal.status !== "pending")
			throw new GovernanceConflictError("Credit proposal is already final");
		if (proposal.proposedBy === input.actorRef)
			throw new GovernanceConflictError(
				"Proposal creator cannot approve their own credit proposal",
			);
		if (
			proposal.approvals.some(
				(approval) =>
					approval.actorRef === input.actorRef || approval.role === input.role,
			)
		)
			throw new GovernanceConflictError(
				"Committee roles and approvers must be unique",
			);
		if (
			input.role === "security_officer" &&
			proposal.borrowerType === "agent" &&
			proposal.securityAssessment?.decision === "block"
		)
			throw new GovernanceConflictError(
				"Security officer cannot override an agent-security hard block",
			);
		proposal.approvals.push({
			...input,
			approvalId: `approval_${randomUUID()}`,
			createdAt: new Date().toISOString(),
		});
		if (input.decision === "reject") proposal.status = "rejected";
		else if (
			COMMITTEE_ROLES.every((role) =>
				proposal.approvals.some(
					(approval) =>
						approval.role === role && approval.decision === "approve",
				),
			)
		)
			proposal.status = "approved";
		proposal.updatedAt = new Date().toISOString();
		writeJsonFileAtomic(file(), db);
		return proposal;
	});
}

export function listCreditProposals(organizationId?: string): CreditProposal[] {
	const db = readJsonFile<GovernanceDb>(file(), EMPTY_DB);
	return db.proposals
		.filter(
			(proposal) =>
				!organizationId || proposal.organizationId === organizationId,
		)
		.map(refreshExpiry)
		.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function getCreditProposal(proposalId: string): CreditProposal | null {
	return (
		listCreditProposals().find(
			(proposal) => proposal.proposalId === proposalId,
		) ?? null
	);
}

export function assertCommitteeAuthorization(input: {
	proposalId: string;
	assetId: string;
	borrowerRef: string;
	principalCents: number;
	currency: string;
}): CreditProposal {
	const proposal = getCreditProposal(input.proposalId);
	if (!proposal || proposal.status !== "approved")
		throw new GovernanceConflictError(
			"Funding requires an approved, unexpired credit-committee proposal",
		);
	if (
		proposal.assetId !== input.assetId ||
		(isPairwiseSubjectReference(proposal.borrowerRef)
			? !verifyPairwiseSubjectReference(proposal.borrowerRef, {
					organizationId: proposal.organizationId,
					context: CREDIT_SUBJECT_CONTEXT,
					subjectId: input.borrowerRef,
				})
			: proposal.borrowerRef !== input.borrowerRef) ||
		proposal.requestedPrincipalCents !== input.principalCents ||
		proposal.currency !== input.currency
	)
		throw new GovernanceConflictError(
			"Funding command does not match the approved credit proposal",
		);
	return proposal;
}
