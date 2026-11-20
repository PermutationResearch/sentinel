import { randomUUID } from "node:crypto";
import {
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import {
	derivePairwiseSubjectReference,
	derivePairwiseSubjectReferenceSet,
	isPairwiseSubjectReference,
} from "./privacy/subject-reference.js";

export const CUSTODY_COMPLIANCE_CASE_TYPES = [
	"kyc",
	"kyb",
	"beneficial_ownership",
	"sanctions",
	"pep",
	"adverse_media",
	"source_of_funds",
	"source_of_asset",
	"transaction_monitoring",
] as const;
export type CustodyComplianceCaseType =
	(typeof CUSTODY_COMPLIANCE_CASE_TYPES)[number];

export type CustodyComplianceCase = {
	caseId: string;
	organizationId: string;
	subjectType: "borrower" | "beneficial_owner" | "lender" | "provider" | "spv";
	subjectRefHash: string;
	jurisdiction: string;
	caseType: CustodyComplianceCaseType;
	status: "pending" | "review" | "cleared" | "rejected" | "expired";
	providerRef?: string;
	resultHash?: string;
	reasonCodes: string[];
	reviewerOne?: string;
	reviewerTwo?: string;
	expiresAt?: string;
	createdAt: string;
	updatedAt: string;
};

export type ComplianceEvidenceBinding = Pick<
	CustodyComplianceCase,
	| "caseId"
	| "organizationId"
	| "subjectType"
	| "subjectRefHash"
	| "caseType"
	| "resultHash"
	| "providerRef"
	| "expiresAt"
>;

type ComplianceDb = { cases: CustodyComplianceCase[] };
const EMPTY_DB: ComplianceDb = { cases: [] };

function file(): string {
	return (
		process.env.CUSTODY_COMPLIANCE_FILE ??
		"./data/custody-compliance-cases.json"
	);
}

export class ComplianceCaseConflictError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "ComplianceCaseConflictError";
	}
}

const COMPLIANCE_SUBJECT_CONTEXT = "regulatory_compliance";
const COMPLIANCE_REFERENCE_LOOKBACK_EPOCHS = 32;

export function complianceSubjectReferences(
	organizationId: string,
	subjectRef: string,
): string[] {
	if (isPairwiseSubjectReference(subjectRef)) return [subjectRef];
	return derivePairwiseSubjectReferenceSet(
		{
			organizationId,
			context: COMPLIANCE_SUBJECT_CONTEXT,
			subjectId: subjectRef,
		},
		COMPLIANCE_REFERENCE_LOOKBACK_EPOCHS,
	);
}

export function toComplianceSubjectReference(
	organizationId: string,
	subjectRef: string,
): string {
	return isPairwiseSubjectReference(subjectRef)
		? subjectRef
		: derivePairwiseSubjectReference({
				organizationId,
				context: COMPLIANCE_SUBJECT_CONTEXT,
				subjectId: subjectRef,
			});
}

export async function openComplianceCase(
	input: Omit<
		CustodyComplianceCase,
		| "caseId"
		| "status"
		| "reasonCodes"
		| "reviewerOne"
		| "reviewerTwo"
		| "createdAt"
		| "updatedAt"
	>,
): Promise<CustodyComplianceCase> {
	return withFileLock(file(), () => {
		const db = readJsonFile<ComplianceDb>(file(), EMPTY_DB);
		const acceptedSubjectRefs = complianceSubjectReferences(
			input.organizationId,
			input.subjectRefHash,
		);
		const active = db.cases.find(
			(candidate) =>
				candidate.organizationId === input.organizationId &&
				candidate.subjectType === input.subjectType &&
				acceptedSubjectRefs.includes(candidate.subjectRefHash) &&
				candidate.caseType === input.caseType &&
				["pending", "review", "cleared"].includes(candidate.status) &&
				(!candidate.expiresAt || Date.parse(candidate.expiresAt) > Date.now()),
		);
		if (active)
			throw new ComplianceCaseConflictError(
				"An active compliance case already exists for this subject and type",
			);
		const createdAt = new Date().toISOString();
		const complianceCase: CustodyComplianceCase = {
			...input,
			subjectRefHash: toComplianceSubjectReference(
				input.organizationId,
				input.subjectRefHash,
			),
			caseId: `compliance_${randomUUID()}`,
			status: "pending",
			reasonCodes: [],
			createdAt,
			updatedAt: createdAt,
		};
		db.cases.push(complianceCase);
		writeJsonFileAtomic(file(), db);
		return complianceCase;
	});
}

export async function reviewComplianceCase(
	caseId: string,
	input: {
		decision: "clear" | "reject";
		reviewerRef: string;
		resultHash: string;
		providerRef?: string;
		reasonCodes?: string[];
		expiresAt?: string;
	},
): Promise<CustodyComplianceCase> {
	return withFileLock(file(), () => {
		const db = readJsonFile<ComplianceDb>(file(), EMPTY_DB);
		const complianceCase = db.cases.find(
			(candidate) => candidate.caseId === caseId,
		);
		if (!complianceCase)
			throw new ComplianceCaseConflictError("Compliance case not found");
		if (["cleared", "rejected", "expired"].includes(complianceCase.status))
			throw new ComplianceCaseConflictError("Compliance case is already final");
		if (complianceCase.reviewerOne === input.reviewerRef)
			throw new ComplianceCaseConflictError(
				"Dual control requires a different second reviewer",
			);
		if (input.decision === "reject") {
			complianceCase.status = "rejected";
			complianceCase.reviewerTwo = input.reviewerRef;
		} else if (!complianceCase.reviewerOne) {
			complianceCase.status = "review";
			complianceCase.reviewerOne = input.reviewerRef;
		} else {
			complianceCase.status = "cleared";
			complianceCase.reviewerTwo = input.reviewerRef;
		}
		complianceCase.resultHash = input.resultHash;
		complianceCase.providerRef = input.providerRef;
		complianceCase.reasonCodes = input.reasonCodes ?? [];
		complianceCase.expiresAt = input.expiresAt;
		complianceCase.updatedAt = new Date().toISOString();
		writeJsonFileAtomic(file(), db);
		return complianceCase;
	});
}

export function listComplianceCases(
	subjectRefHash?: string,
	organizationId?: string,
): CustodyComplianceCase[] {
	const db = readJsonFile<ComplianceDb>(file(), EMPTY_DB);
	if (
		subjectRefHash &&
		!organizationId &&
		!isPairwiseSubjectReference(subjectRefHash)
	) {
		throw new ComplianceCaseConflictError(
			"organizationId is required to resolve a pairwise compliance subject",
		);
	}
	const acceptedSubjectRefs =
		subjectRefHash && organizationId
			? complianceSubjectReferences(organizationId, subjectRefHash)
			: subjectRefHash
				? [subjectRefHash]
				: [];
	return db.cases.filter(
		(item) =>
			(!subjectRefHash || acceptedSubjectRefs.includes(item.subjectRefHash)) &&
			(!organizationId || item.organizationId === organizationId),
	);
}

export function complianceSubjectReady(
	subjectRefHash: string,
	required: CustodyComplianceCaseType[],
	options?: {
		subjectType?: CustodyComplianceCase["subjectType"];
		jurisdiction?: string;
		organizationId?: string;
	},
): {
	ready: boolean;
	missing: CustodyComplianceCaseType[];
	caseIds: string[];
	evidence: ComplianceEvidenceBinding[];
} {
	const activeCleared = listComplianceCases(
		subjectRefHash,
		options?.organizationId,
	).filter(
		(item) =>
			item.status === "cleared" &&
			(!options?.subjectType || item.subjectType === options.subjectType) &&
			(!options?.jurisdiction || item.jurisdiction === options.jurisdiction) &&
			(!item.expiresAt || Date.parse(item.expiresAt) > Date.now()),
	);
	const missing = required.filter(
		(type) => !activeCleared.some((item) => item.caseType === type),
	);
	return {
		ready: missing.length === 0,
		missing,
		caseIds: activeCleared
			.filter((item) => required.includes(item.caseType))
			.map((item) => item.caseId),
		evidence: activeCleared
			.filter((item) => required.includes(item.caseType))
			.map((item) => ({
				caseId: item.caseId,
				organizationId: item.organizationId,
				subjectType: item.subjectType,
				subjectRefHash: item.subjectRefHash,
				caseType: item.caseType,
				resultHash: item.resultHash,
				providerRef: item.providerRef,
				expiresAt: item.expiresAt,
			})),
	};
}
