/**
 * Provider integration boundary for the custody-first pilot. Implementations
 * may be backed by an API, a signed export, or a webhook, but must normalize to
 * a signed attestation before the passport can progress. A provider outage is
 * deliberately never converted into an approval.
 */
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import type { SignedAttestationInput } from "./asset-passport.js";

export const CUSTODY_ADAPTER_KINDS = [
	"spv",
	"trustee",
	"vault",
	"title_lien",
	"provenance",
	"stolen_property",
	"insurance",
	"appraisal",
] as const;
export type CustodyAdapterKind = (typeof CUSTODY_ADAPTER_KINDS)[number];

export type AdapterRequest = {
	assetId: string;
	idempotencyKey: string;
	payload: Record<string, unknown>;
};
export type AdapterStatus =
	| { state: "pending"; externalRef: string }
	| { state: "completed"; externalRef: string; payload: unknown }
	| { state: "rejected"; externalRef: string; reason: string }
	| { state: "unavailable"; reason: string };

export interface CustodyProviderAdapter {
	readonly kind: CustodyAdapterKind;
	submit(request: AdapterRequest): Promise<{ externalRef: string }>;
	getStatus(externalRef: string): Promise<AdapterStatus>;
	verifyWebhook(signature: string, payload: string): Promise<boolean>;
	normalizeResult(payload: unknown): SignedAttestationInput;
	reconcile(since: string): Promise<AdapterStatus[]>;
}

export class ExternalAdapterUnavailableError extends Error {
	constructor(kind: CustodyAdapterKind) {
		super(`${kind} adapter is not configured; approval is blocked`);
		this.name = "ExternalAdapterUnavailableError";
	}
}

/** Safe default until a KYB-approved provider and signed webhook verifier exist. */
export function createDisabledAdapter(
	kind: CustodyAdapterKind,
): CustodyProviderAdapter {
	const unavailable = () => {
		throw new ExternalAdapterUnavailableError(kind);
	};
	return {
		kind,
		submit: unavailable,
		getStatus: async () => ({
			state: "unavailable",
			reason: `${kind} adapter is not configured`,
		}),
		verifyWebhook: async () => false,
		normalizeResult: unavailable,
		reconcile: unavailable,
	};
}

export type SignedHttpAdapterConfig = {
	kind: CustodyAdapterKind;
	baseUrl: string;
	bearerToken: string;
	webhookSecret: string;
	allowedHostnames: string[];
	timeoutMs?: number;
	/** Provider-specific transformation which must return a signed envelope. */
	normalizeResult: (payload: unknown) => SignedAttestationInput;
};

function safeEqualHex(left: string, right: string): boolean {
	if (!/^[a-f0-9]{64}$/i.test(left) || !/^[a-f0-9]{64}$/i.test(right))
		return false;
	return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

/**
 * Configurable HTTPS adapter for KYB-approved providers. URL allowlisting and
 * secret injection remain deployment responsibilities; HTTP is rejected.
 */
export function createSignedHttpAdapter(
	config: SignedHttpAdapterConfig,
): CustodyProviderAdapter {
	const baseUrl = new URL(config.baseUrl);
	if (baseUrl.protocol !== "https:")
		throw new Error("Custody provider adapters require HTTPS");
	if (!config.allowedHostnames.includes(baseUrl.hostname))
		throw new Error("Custody provider hostname is not allowlisted");
	const request = async (
		path: string,
		init?: RequestInit,
	): Promise<unknown> => {
		const response = await fetch(new URL(path, baseUrl), {
			...init,
			headers: {
				accept: "application/json",
				authorization: `Bearer ${config.bearerToken}`,
				"content-type": "application/json",
				...(init?.headers ?? {}),
			},
			signal: AbortSignal.timeout(config.timeoutMs ?? 8_000),
		});
		if (!response.ok) throw new ExternalAdapterUnavailableError(config.kind);
		return response.json();
	};
	return {
		kind: config.kind,
		async submit(input) {
			const payload = (await request("/v1/verifications", {
				method: "POST",
				headers: {
					"idempotency-key": input.idempotencyKey,
					"x-request-id": randomUUID(),
				},
				body: JSON.stringify({ assetId: input.assetId, ...input.payload }),
			})) as { externalRef?: unknown };
			if (typeof payload.externalRef !== "string")
				throw new Error("Provider response omitted externalRef");
			return { externalRef: payload.externalRef };
		},
		async getStatus(externalRef) {
			return (await request(
				`/v1/verifications/${encodeURIComponent(externalRef)}`,
			)) as AdapterStatus;
		},
		async verifyWebhook(signature, payload) {
			const normalized = signature.replace(/^sha256=/i, "");
			const expected = createHmac("sha256", config.webhookSecret)
				.update(payload)
				.digest("hex");
			return safeEqualHex(normalized, expected);
		},
		normalizeResult: config.normalizeResult,
		async reconcile(since) {
			return (await request(
				`/v1/verifications?since=${encodeURIComponent(since)}`,
			)) as AdapterStatus[];
		},
	};
}
