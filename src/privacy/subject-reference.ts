import { createHmac, timingSafeEqual } from "node:crypto";
import {
	PAIRWISE_SUBJECT_ROTATION_DAYS,
	PAIRWISE_SUBJECT_SECRET,
} from "../config.js";

const VERSION = "psr1";
const KEY_CONTEXT = "reputation-api:pairwise-subject:v1";
const REFERENCE_PATTERN = /^psr1_([0-9]+)_([A-Za-z0-9_-]{43})$/;

export type PairwiseSubjectInput = {
	organizationId: string;
	context: string;
	subjectId: string;
	at?: Date | number;
	secret?: string;
};

export type ParsedPairwiseSubjectReference = {
	version: typeof VERSION;
	epoch: number;
	token: string;
};

function normalized(value: string, label: string): string {
	const result = value.normalize("NFKC").trim();
	if (!result)
		throw new Error(`${label} is required for pairwise subject reference`);
	if (result.length > 500)
		throw new Error(`${label} exceeds pairwise subject reference limit`);
	return result;
}

function secretFor(input?: string): string {
	const value = (input ?? PAIRWISE_SUBJECT_SECRET).trim();
	if (!value) throw new Error("PAIRWISE_SUBJECT_SECRET is required");
	return value;
}

function epochFor(at: Date | number | undefined): number {
	const timestamp =
		at instanceof Date
			? at.getTime()
			: typeof at === "number"
				? at
				: Date.now();
	if (!Number.isFinite(timestamp) || timestamp < 0)
		throw new Error("Invalid pairwise subject reference timestamp");
	const epochMs = PAIRWISE_SUBJECT_ROTATION_DAYS * 86_400_000;
	return Math.floor(timestamp / epochMs);
}

function scopedKey(
	secret: string,
	organizationId: string,
	context: string,
	epoch: number,
): Buffer {
	return createHmac("sha256", secret)
		.update(
			`${KEY_CONTEXT}\u0000${organizationId}\u0000${context}\u0000${epoch}`,
			"utf8",
		)
		.digest();
}

function deriveForEpoch(input: PairwiseSubjectInput, epoch: number): string {
	const organizationId = normalized(
		input.organizationId,
		"organizationId",
	).toLowerCase();
	const context = normalized(input.context, "context").toLowerCase();
	const subjectId = normalized(input.subjectId, "subjectId");
	const token = createHmac(
		"sha256",
		scopedKey(secretFor(input.secret), organizationId, context, epoch),
	)
		.update(subjectId, "utf8")
		.digest("base64url");
	return `${VERSION}_${epoch}_${token}`;
}

export function derivePairwiseSubjectReference(
	input: PairwiseSubjectInput,
): string {
	return deriveForEpoch(input, epochFor(input.at));
}

export function derivePairwiseSubjectReferenceSet(
	input: PairwiseSubjectInput,
	previousEpochs = 8,
): string[] {
	if (
		!Number.isInteger(previousEpochs) ||
		previousEpochs < 0 ||
		previousEpochs > 64
	)
		throw new Error("previousEpochs must be an integer between 0 and 64");
	const current = epochFor(input.at);
	return Array.from({ length: previousEpochs + 1 }, (_, offset) =>
		deriveForEpoch(input, current - offset),
	);
}

export function parsePairwiseSubjectReference(
	reference: string,
): ParsedPairwiseSubjectReference | null {
	const match = REFERENCE_PATTERN.exec(reference);
	if (!match) return null;
	const epoch = Number(match[1]);
	if (!Number.isSafeInteger(epoch) || epoch < 0) return null;
	return { version: VERSION, epoch, token: match[2] };
}

export function isPairwiseSubjectReference(reference: string): boolean {
	return parsePairwiseSubjectReference(reference) !== null;
}

export function verifyPairwiseSubjectReference(
	reference: string,
	input: Omit<PairwiseSubjectInput, "at">,
): boolean {
	const parsed = parsePairwiseSubjectReference(reference);
	if (!parsed) return false;
	const expected = deriveForEpoch(input, parsed.epoch);
	const actualBytes = Buffer.from(reference);
	const expectedBytes = Buffer.from(expected);
	return (
		actualBytes.length === expectedBytes.length &&
		timingSafeEqual(actualBytes, expectedBytes)
	);
}
