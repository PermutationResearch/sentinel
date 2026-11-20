import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

type ReviewStatus = "pending" | "false-positive" | "valid-block";

interface SentinelDecisionEvent {
	event_id?: string;
	source?: string;
	tenant_id?: string;
	clientId?: string;
	request_id?: string;
	requestId?: string;
	trace_id?: string;
	decision?: string;
	reason_codes?: string[];
	reasonCodes?: string[];
	policy_version?: string;
	policyVersion?: string;
	agent_ref?: string;
	latency_ms?: number;
	at?: string;
	details?: Record<string, unknown>;
}

interface DecisionReview {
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
	eventId?: string;
	traceId?: string;
	receiptId?: string;
	reasonCodes?: string[];
	policyVersion?: string;
	identityConfidence?: string;
	identityConfidenceScore?: number;
	networkTenantsSeen?: number;
	estimatedCostSavedUsd?: number;
	agentRefHash?: string;
	source?: string;
	latencyMs?: number;
}

const RAW_PAYLOAD_KEYS = new Set([
	"body",
	"content",
	"messages",
	"model_response",
	"prompt",
	"rawPrompt",
	"rawResponse",
	"requestBody",
	"response",
	"responseBody",
]);

const DEFAULT_REVIEW_DECISIONS = [
	"blocked-injection",
	"blocked-reputation",
	"blocked-output-scan",
	"challenge",
	"observe-injection",
	"observe-reputation",
];

async function main() {
	const args = parseArgs(process.argv.slice(2));
	const input = requiredArg(args.input, "--input is required");
	const output = args.output ?? "data/false-positive-reviews.json";
	const decisions = stringListArg(args.decisions) ?? DEFAULT_REVIEW_DECISIONS;
	const allowRawPayload = args.allowRawPayload === "true";
	const existing = await loadReviewFile(output);
	const existingById = new Map(
		existing.map((review) => [review.reviewId, review]),
	);
	const events = await loadEvents(input);
	const now = args.createdAt ?? new Date().toISOString();
	let imported = 0;
	let skippedDecision = 0;
	let skippedDuplicate = 0;
	let skippedMissingIds = 0;

	for (const event of events) {
		if (!allowRawPayload) assertNoRawPayload(event);
		if (!event.decision || !decisions.includes(event.decision)) {
			skippedDecision += 1;
			continue;
		}
		const review = reviewFromEvent(event, now);
		if (!review) {
			skippedMissingIds += 1;
			continue;
		}
		const existingReview = existingById.get(review.reviewId);
		if (existingReview && existingReview.status !== "pending") {
			skippedDuplicate += 1;
			continue;
		}
		if (existingReview && args.overwritePending !== "true") {
			skippedDuplicate += 1;
			continue;
		}
		existingById.set(review.reviewId, { ...existingReview, ...review });
		imported += 1;
	}

	const reviews = [...existingById.values()].sort(
		(a, b) =>
			(a.createdAt || "").localeCompare(b.createdAt || "") ||
			a.reviewId.localeCompare(b.reviewId),
	);
	await writeFile(output, `${JSON.stringify(reviews, null, 2)}\n`, "utf8");

	const report = {
		input,
		output,
		events: events.length,
		imported,
		totalReviews: reviews.length,
		skippedDecision,
		skippedDuplicate,
		skippedMissingIds,
		reviewDecisions: decisions,
	};
	console.log(JSON.stringify(report, null, 2));
}

async function loadEvents(path: string): Promise<SentinelDecisionEvent[]> {
	const text = await readFile(path, "utf8");
	const trimmed = text.trim();
	if (!trimmed) return [];
	if (trimmed.startsWith("[")) {
		const payload = JSON.parse(trimmed) as unknown;
		if (!Array.isArray(payload))
			throw new Error(`${path} must contain an array or JSONL`);
		return payload.filter(isObject) as SentinelDecisionEvent[];
	}
	return text
		.split(/\r?\n/)
		.filter(Boolean)
		.map((line) => JSON.parse(line) as SentinelDecisionEvent)
		.filter(isObject);
}

async function loadReviewFile(path: string): Promise<DecisionReview[]> {
	try {
		const text = await readFile(path, "utf8");
		if (!text.trim()) return [];
		const payload = JSON.parse(text) as unknown;
		if (!Array.isArray(payload))
			throw new Error(`${path} must contain a JSON array`);
		return payload.filter(isDecisionReview);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
		throw error;
	}
}

function reviewFromEvent(
	event: SentinelDecisionEvent,
	createdAt: string,
): DecisionReview | undefined {
	const clientId = event.tenant_id ?? event.clientId;
	const requestId = event.request_id ?? event.requestId;
	if (!clientId || !requestId || !event.decision) return undefined;
	const details = event.details ?? {};
	const receiptId =
		stringValue(details.receiptId) ?? stringValue(details.receipt_id);
	const reviewId = `review_${hashStable([clientId, requestId, receiptId ?? "no-receipt"])}`;
	const routePath =
		stringValue(details.route) ??
		stringValue(details.routePath) ??
		stringValue(details.path);

	return {
		reviewId,
		clientId,
		requestId,
		decision: event.decision,
		status: "pending",
		routePath,
		createdAt,
		eventId: event.event_id,
		traceId: event.trace_id,
		receiptId,
		reasonCodes: event.reason_codes ?? event.reasonCodes,
		policyVersion: event.policy_version ?? event.policyVersion,
		identityConfidence: stringValue(details.identityConfidence),
		identityConfidenceScore: numberValue(details.identityConfidenceScore),
		networkTenantsSeen: numberValue(details.networkTenantsSeen),
		estimatedCostSavedUsd: numberValue(details.estimatedCostSavedUsd),
		agentRefHash: event.agent_ref ? hashStable([event.agent_ref]) : undefined,
		source: event.source,
		latencyMs: event.latency_ms,
	};
}

function assertNoRawPayload(value: unknown, path = "$"): void {
	if (!value || typeof value !== "object") return;
	for (const [key, nested] of Object.entries(
		value as Record<string, unknown>,
	)) {
		if (RAW_PAYLOAD_KEYS.has(key)) {
			throw new Error(
				`${path}.${key} looks like raw request/response content. Remove raw payloads or pass --allowRawPayload true for local-only conversion.`,
			);
		}
		assertNoRawPayload(nested, `${path}.${key}`);
	}
}

function stringValue(value: unknown): string | undefined {
	return typeof value === "string" && value ? value : undefined;
}

function numberValue(value: unknown): number | undefined {
	return typeof value === "number" && Number.isFinite(value)
		? value
		: undefined;
}

function hashStable(parts: string[]): string {
	return createHash("sha256")
		.update(parts.join("\0"))
		.digest("hex")
		.slice(0, 16);
}

function isObject(value: unknown): value is Record<string, unknown> {
	return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function isDecisionReview(value: unknown): value is DecisionReview {
	return Boolean(
		isObject(value) &&
			typeof value.reviewId === "string" &&
			typeof value.clientId === "string" &&
			typeof value.requestId === "string" &&
			typeof value.decision === "string" &&
			typeof value.status === "string",
	);
}

function stringListArg(value: string | undefined): string[] | undefined {
	if (!value) return undefined;
	return value
		.split(",")
		.map((item) => item.trim())
		.filter(Boolean);
}

function requiredArg(value: string | undefined, message: string): string {
	if (!value) throw new Error(message);
	return value;
}

function parseArgs(args: string[]): Record<string, string> {
	const out: Record<string, string> = {};
	for (let i = 0; i < args.length; i++) {
		const arg = args[i];
		if (!arg.startsWith("--")) continue;
		const key = arg.slice(2);
		const next = args[i + 1];
		if (!next || next.startsWith("--")) {
			out[key] = "true";
			continue;
		}
		out[key] = next;
		i += 1;
	}
	return out;
}

void main().catch((error) => {
	console.error(error instanceof Error ? error.message : String(error));
	process.exit(1);
});
