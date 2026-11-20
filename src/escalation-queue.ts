/**
 * escalation-queue.ts — Human review queue for policy "escalate" outcomes.
 *
 * When content policy triggers escalate, the request is held (not forwarded upstream),
 * a review ticket is created, and a webhook notifies the operator's review queue.
 * Metadata only — prompts are hashed, not stored verbatim.
 */

import { createHash, randomUUID } from "node:crypto";
import {
	assertSafeDbPath,
	fileMtimeMs,
	readJsonFile,
	tryPersist,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import {
	assertSafeWebhookTarget,
	fetchPinnedUrl,
} from "./helpers/dns-safety.js";
import { logger } from "./logger.js";

export type EscalationStatus = "pending" | "approved" | "denied" | "expired";

export type EscalationTicket = {
	reviewId: string;
	tenantId: string;
	requestId: string;
	traceId: string;
	agentId?: number;
	category: string;
	policyAction: "escalate";
	promptHash: string;
	status: EscalationStatus;
	createdAt: string;
	expiresAt: string;
	webhookDelivered: boolean;
	details?: Record<string, unknown>;
};

const DB_FILE =
	process.env.ESCALATION_DB_FILE ??
	`${process.env.DATA_DIR ?? "./data"}/escalations.json`;
assertSafeDbPath(DB_FILE);

const TTL_MS = Number(process.env.ESCALATION_TTL_MS ?? 86_400_000); // 24h
const store = new Map<string, EscalationTicket>();
let lastMtime = 0;

function refreshFromDisk(force = false): void {
	const mtime = fileMtimeMs(DB_FILE);
	if (!force && mtime <= lastMtime) return;
	const rows = readJsonFile<EscalationTicket[]>(DB_FILE, []);
	store.clear();
	for (const row of rows) store.set(row.reviewId, row);
	lastMtime = mtime;
}

async function persist(): Promise<void> {
	await withFileLock(DB_FILE, () => {
		const onDisk = readJsonFile<EscalationTicket[]>(DB_FILE, []);
		const merged = new Map(onDisk.map((r) => [r.reviewId, r]));
		for (const [id, row] of store.entries()) merged.set(id, row);
		const cutoff = Date.now() - TTL_MS * 2;
		const kept = [...merged.values()].filter(
			(r) => new Date(r.createdAt).getTime() > cutoff,
		);
		writeJsonFileAtomic(DB_FILE, kept);
		for (const r of kept) store.set(r.reviewId, r);
		lastMtime = fileMtimeMs(DB_FILE);
	});
}

refreshFromDisk(true);

export function hashPrompt(text: string): string {
	return createHash("sha256").update(text).digest("hex");
}

export type CreateEscalationInput = {
	tenantId: string;
	requestId: string;
	traceId: string;
	agentId?: number;
	category: string;
	promptText: string;
	webhookUrl?: string;
	details?: Record<string, unknown>;
};

export type EscalationResult = {
	reviewId: string;
	ticket: EscalationTicket;
	webhookDelivered: boolean;
};

/** Create ticket and optionally notify review webhook. */
export async function createEscalation(
	input: CreateEscalationInput,
): Promise<EscalationResult> {
	refreshFromDisk();
	const now = Date.now();
	const reviewId = `esc_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
	const ticket: EscalationTicket = {
		reviewId,
		tenantId: input.tenantId,
		requestId: input.requestId,
		traceId: input.traceId,
		agentId: input.agentId,
		category: input.category,
		policyAction: "escalate",
		promptHash: hashPrompt(input.promptText),
		status: "pending",
		createdAt: new Date(now).toISOString(),
		expiresAt: new Date(now + TTL_MS).toISOString(),
		webhookDelivered: false,
		details: input.details,
	};
	store.set(reviewId, ticket);
	tryPersist(persist, "escalation:create");

	let webhookDelivered = false;
	if (input.webhookUrl) {
		webhookDelivered = await dispatchEscalationWebhook(
			input.webhookUrl,
			ticket,
		).catch(() => false);
		ticket.webhookDelivered = webhookDelivered;
		tryPersist(persist, "escalation:webhook");
	}

	return { reviewId, ticket, webhookDelivered };
}

async function dispatchEscalationWebhook(
	webhookUrl: string,
	ticket: EscalationTicket,
): Promise<boolean> {
	const safeTarget = await assertSafeWebhookTarget(webhookUrl);
	const payload = {
		event: "sentinel.policy.escalate",
		review_id: ticket.reviewId,
		tenant_id: ticket.tenantId,
		request_id: ticket.requestId,
		trace_id: ticket.traceId,
		category: ticket.category,
		prompt_hash: ticket.promptHash,
		status: ticket.status,
		created_at: ticket.createdAt,
		expires_at: ticket.expiresAt,
		details: ticket.details,
	};
	const res = await fetchPinnedUrl(safeTarget, {
		kind: "webhook",
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(payload),
		timeoutMs: 8_000,
		maxBytes: 32 * 1024,
	});
	if (!res.ok) {
		logger.warn(
			{ reviewId: ticket.reviewId, status: res.status },
			"Escalation webhook failed",
		);
		return false;
	}
	return true;
}

export function getEscalation(reviewId: string): EscalationTicket | null {
	refreshFromDisk();
	return store.get(reviewId) ?? null;
}

export function listEscalations(
	tenantId: string,
	limit = 50,
): EscalationTicket[] {
	refreshFromDisk();
	return [...store.values()]
		.filter((t) => t.tenantId === tenantId)
		.sort((a, b) => b.createdAt.localeCompare(a.createdAt))
		.slice(0, limit);
}

export async function resolveEscalation(
	reviewId: string,
	status: "approved" | "denied",
): Promise<EscalationTicket | null> {
	refreshFromDisk();
	const ticket = store.get(reviewId);
	if (!ticket || ticket.status !== "pending") return null;
	ticket.status = status;
	store.set(reviewId, ticket);
	await persist();
	return ticket;
}
