/**
 * receipt.v1 for Sentinel verdicts.
 *
 * The shared format, rules and verifier live in HSM-II:
 * docs/company-os/RECEIPT_V1.md, schemas/receipt.v1.json, scripts/receipt-verify.mjs.
 *
 * A verdict judges someone else's traffic. It is an `executed` action by
 * `service:sentinel` with `external: false` and no approval.
 * - `request`: SHA-256 of the RFC 8785 form of {tenant_id, request_id, trace_id, agent_ref}.
 * - `evidence`: the signed verdict's `payload_sha256`.
 * - `hash`: SHA-256 of the receipt without `hash`, in RFC 8785 form.
 */
import { createHash } from "node:crypto";

export type ReceiptV1 = {
	schema: "receipt.v1";
	id: string;
	system: "sentinel";
	tenant: string;
	seq: number;
	prev: string | null;
	at: string;
	actor: string;
	action: string;
	external: boolean;
	request: string;
	approval: null;
	outcome: "executed";
	evidence: string[];
	hash: string;
};

export type VerdictForReceipt = {
	payload: {
		receipt_id: string;
		issued_at: string;
		tenant_id: string;
		request_id: string;
		trace_id: string;
		agent_ref: string | null;
	};
	envelope: { payload_sha256: string };
};

/** RFC 8785 for JSON values without floats: keys in UTF-16 code-unit order. */
export function canonicalJson(value: unknown): string {
	if (value === null || typeof value !== "object") {
		if (typeof value === "number" && !Number.isInteger(value))
			throw new TypeError("receipt values cannot be floats");
		return JSON.stringify(value);
	}
	if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
	const record = value as Record<string, unknown>;
	return `{${Object.keys(record)
		.filter((key) => record[key] !== undefined)
		.sort()
		.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
		.join(",")}}`;
}

const sha256 = (text: string) =>
	createHash("sha256").update(text, "utf8").digest("hex");

export function receiptV1Hash(receipt: Record<string, unknown>): string {
	return sha256(canonicalJson({ ...receipt, hash: undefined }));
}

export function verdictReceiptV1(
	verdict: VerdictForReceipt,
	seq: number,
	prev: string | null,
): ReceiptV1 {
	const { payload } = verdict;
	const body: Omit<ReceiptV1, "hash"> = {
		schema: "receipt.v1",
		id: `sentinel:${payload.receipt_id}`,
		system: "sentinel",
		tenant: payload.tenant_id,
		seq,
		prev,
		at: new Date(payload.issued_at).toISOString(),
		actor: "service:sentinel",
		action: "gateway.verdict",
		external: false,
		request: sha256(
			canonicalJson({
				tenant_id: payload.tenant_id,
				request_id: payload.request_id,
				trace_id: payload.trace_id,
				agent_ref: payload.agent_ref,
			}),
		),
		approval: null,
		outcome: "executed",
		evidence: [verdict.envelope.payload_sha256],
	};
	return { ...body, hash: receiptV1Hash(body) };
}
