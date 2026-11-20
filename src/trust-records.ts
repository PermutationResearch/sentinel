import { createHash, randomUUID } from "node:crypto";
import {
	fileMtimeMs,
	readJsonFile,
	tryPersist,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";

export type ValidatorType = "tee" | "replay" | "human" | "zk";
export type ValidationStatus =
	| "pending"
	| "passed"
	| "failed"
	| "disputed"
	| "expired";
export type SettlementStatus =
	| "none"
	| "held"
	| "released"
	| "refunded"
	| "forfeited";

export type EconomicTerms = {
	feeCents?: number;
	bondCents?: number;
	escrowCents?: number;
	settlementStatus?: SettlementStatus;
};

export type AgentIdentityRecord = {
	version: "erc8004-offchain-v1";
	identityId: string;
	agentId: number;
	tenantId?: string;
	subjectType: "agent";
	resolver: "declared" | "api-key" | "fingerprint" | "explicit";
	externalRef?: string;
	walletAddress?: string;
	metadata?: Record<string, unknown>;
	createdAt: string;
};

export type ReviewerSignals = {
	reviewerAgentId?: number;
	reviewerApiKey?: string;
	reviewerQuality?: number;
	historicalAccuracy?: number;
	stakeCents?: number;
	tenantTrust?: number;
	authStrength?: number;
	computedWeight: number;
	rawValue: number;
	weightedValue: number;
};

export type FeedbackRecord = {
	version: "erc8004-offchain-v1";
	feedbackId: string;
	agentId: number;
	reviewerRef: string;
	source: string;
	value: number;
	weightedValue: number;
	confidence?: number;
	reason?: string;
	tag1?: string;
	tag2?: string;
	validationRef?: string;
	evidenceUri?: string;
	evidenceHash?: string;
	reviewer: ReviewerSignals;
	economics?: EconomicTerms;
	metadata?: Record<string, unknown>;
	createdAt: string;
};

export type ValidationRecord = {
	version: "erc8004-offchain-v1";
	validationId: string;
	agentId: number;
	validatorType: ValidatorType;
	validatorId: string;
	createdAt: string;
	completedAt?: string;
	evidenceUri?: string;
	evidenceHash?: string;
	codeHash?: string;
	confidence: number;
	status: ValidationStatus;
	economics?: EconomicTerms;
	metadata?: Record<string, unknown>;
};

const IDENTITY_FILE =
	process.env.IDENTITY_RECORDS_FILE ?? "./data/identity-records.json";
const FEEDBACK_FILE =
	process.env.FEEDBACK_RECORDS_FILE ?? "./data/feedback-records.json";
const VALIDATION_FILE =
	process.env.VALIDATION_RECORDS_FILE ?? "./data/validation-records.json";

type RecordDb = {
	identities: AgentIdentityRecord[];
	feedback: FeedbackRecord[];
	validations: ValidationRecord[];
};

let db: RecordDb = {
	identities: [],
	feedback: [],
	validations: [],
};
let lastMtime = 0;

function refresh(force = false): void {
	const mtimes = [IDENTITY_FILE, FEEDBACK_FILE, VALIDATION_FILE].map(
		fileMtimeMs,
	);
	const maxMtime = Math.max(...mtimes, 0);
	if (!force && maxMtime <= lastMtime) return;
	db = {
		identities: readJsonFile<AgentIdentityRecord[]>(IDENTITY_FILE, []),
		feedback: readJsonFile<FeedbackRecord[]>(FEEDBACK_FILE, []),
		validations: readJsonFile<ValidationRecord[]>(VALIDATION_FILE, []),
	};
	lastMtime = maxMtime;
}

async function persist(): Promise<void> {
	const lockName = `${FEEDBACK_FILE}.trust-records`;
	await withFileLock(lockName, () => {
		writeJsonFileAtomic(IDENTITY_FILE, db.identities);
		writeJsonFileAtomic(FEEDBACK_FILE, db.feedback);
		writeJsonFileAtomic(VALIDATION_FILE, db.validations);
		lastMtime = Math.max(
			fileMtimeMs(IDENTITY_FILE),
			fileMtimeMs(FEEDBACK_FILE),
			fileMtimeMs(VALIDATION_FILE),
		);
	});
}

function persistBestEffort(label: string): void {
	tryPersist(persist, label);
}

function trimRecent<T extends { createdAt: string }>(
	rows: T[],
	limit = 2_000,
): T[] {
	return rows
		.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
		.slice(0, limit);
}

refresh(true);

export function makeReviewerRef(input: string): string {
	return `sha256:${createHash("sha256").update(input).digest("hex")}`;
}

export function buildIdentityRecord(
	input: Omit<AgentIdentityRecord, "version" | "identityId" | "createdAt">,
): AgentIdentityRecord {
	return {
		version: "erc8004-offchain-v1",
		identityId: `id_${randomUUID()}`,
		createdAt: new Date().toISOString(),
		...input,
	};
}

export function upsertIdentityRecord(
	record: AgentIdentityRecord,
): AgentIdentityRecord {
	refresh();
	const idx = db.identities.findIndex(
		(r) => r.agentId === record.agentId && r.resolver === record.resolver,
	);
	if (idx >= 0) db.identities[idx] = record;
	else db.identities.unshift(record);
	db.identities = trimRecent(db.identities, 5_000);
	persistBestEffort("upsertIdentityRecord");
	return record;
}

export function listIdentityRecords(agentId?: number): AgentIdentityRecord[] {
	refresh();
	return db.identities.filter(
		(r) => agentId === undefined || r.agentId === agentId,
	);
}

export function createFeedbackRecord(
	input: Omit<FeedbackRecord, "version" | "feedbackId" | "createdAt">,
): FeedbackRecord {
	refresh();
	const record: FeedbackRecord = {
		version: "erc8004-offchain-v1",
		feedbackId: `fb_${randomUUID()}`,
		createdAt: new Date().toISOString(),
		...input,
	};
	db.feedback.unshift(record);
	db.feedback = trimRecent(db.feedback, 10_000);
	persistBestEffort("createFeedbackRecord");
	return record;
}

export function listFeedbackRecords(
	agentId?: number,
	limit = 50,
): FeedbackRecord[] {
	refresh();
	return db.feedback
		.filter((r) => agentId === undefined || r.agentId === agentId)
		.slice(0, limit);
}

export function createValidationRecord(
	input: Omit<ValidationRecord, "version" | "validationId" | "createdAt">,
): ValidationRecord {
	refresh();
	const record: ValidationRecord = {
		version: "erc8004-offchain-v1",
		validationId: `val_${randomUUID()}`,
		createdAt: new Date().toISOString(),
		...input,
	};
	db.validations.unshift(record);
	db.validations = trimRecent(db.validations, 10_000);
	persistBestEffort("createValidationRecord");
	return record;
}

export function listValidationRecords(
	agentId?: number,
	limit = 50,
): ValidationRecord[] {
	refresh();
	return db.validations
		.filter((r) => agentId === undefined || r.agentId === agentId)
		.slice(0, limit);
}
