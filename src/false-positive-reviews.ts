import { randomUUID } from "node:crypto";
import {
	assertSafeDbPath,
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";

const DB_FILE =
	process.env.FALSE_POSITIVE_REVIEW_DB_FILE ??
	`${process.env.DATA_DIR ?? "./data"}/false-positive-reviews.json`;
assertSafeDbPath(DB_FILE);

export type ReviewStatus = "pending" | "false-positive" | "valid-block";

export type DecisionReview = {
	reviewId: string;
	clientId: string;
	requestId: string;
	decision: string;
	status: ReviewStatus;
	routePath?: string;
	notes?: string;
	reviewer?: string;
	policySuggestion?: Record<string, unknown>;
	autoTuneApplied?: boolean;
	createdAt: string;
	reviewedAt?: string;
};

const reviews = new Map<string, DecisionReview>();
let lastMtime = 0;

function refreshFromDisk(): void {
	const mtime = fileMtimeMs(DB_FILE);
	if (mtime <= lastMtime) return;
	reviews.clear();
	for (const review of readJsonFile<DecisionReview[]>(DB_FILE, [])) {
		reviews.set(review.reviewId, review);
	}
	lastMtime = mtime;
}

async function persist(): Promise<void> {
	await withFileLock(DB_FILE, () => {
		const onDisk = readJsonFile<DecisionReview[]>(DB_FILE, []);
		const merged = new Map<string, DecisionReview>(
			onDisk.map((review) => [review.reviewId, review]),
		);
		for (const [id, review] of reviews.entries()) merged.set(id, review);
		writeJsonFileAtomic(DB_FILE, [...merged.values()]);
		reviews.clear();
		for (const review of merged.values()) reviews.set(review.reviewId, review);
		lastMtime = fileMtimeMs(DB_FILE);
	});
}

refreshFromDisk();

export async function createDecisionReview(input: {
	clientId: string;
	requestId: string;
	decision: string;
	status: ReviewStatus;
	routePath?: string;
	notes?: string;
	reviewer?: string;
	policySuggestion?: Record<string, unknown>;
	autoTuneApplied?: boolean;
}): Promise<DecisionReview> {
	refreshFromDisk();
	const now = new Date().toISOString();
	const review: DecisionReview = {
		reviewId: randomUUID(),
		clientId: input.clientId,
		requestId: input.requestId,
		decision: input.decision,
		status: input.status,
		routePath: input.routePath,
		notes: input.notes,
		reviewer: input.reviewer,
		policySuggestion: input.policySuggestion,
		autoTuneApplied: input.autoTuneApplied,
		createdAt: now,
		reviewedAt: input.status === "pending" ? undefined : now,
	};
	reviews.set(review.reviewId, review);
	await persist();
	return review;
}

export function listDecisionReviews(clientId: string): DecisionReview[] {
	refreshFromDisk();
	return [...reviews.values()]
		.filter((review) => review.clientId === clientId)
		.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function reviewStats(clientId: string): {
	totalReviewed: number;
	falsePositiveReviews: number;
	validBlockReviews: number;
	falsePositiveRate: number;
} {
	const reviewed = listDecisionReviews(clientId).filter(
		(review) => review.status !== "pending",
	);
	const falsePositiveReviews = reviewed.filter(
		(review) => review.status === "false-positive",
	).length;
	const validBlockReviews = reviewed.filter(
		(review) => review.status === "valid-block",
	).length;
	return {
		totalReviewed: reviewed.length,
		falsePositiveReviews,
		validBlockReviews,
		falsePositiveRate:
			reviewed.length > 0 ? falsePositiveReviews / reviewed.length : 0,
	};
}
