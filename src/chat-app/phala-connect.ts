/**
 * Proves, on the asking device, that Phala's gateway key belongs to verified
 * hardware running an approved release, then encrypts chat text to that key.
 * Shared by the browser bundle (phala-entry.ts) and the local helper that lets
 * coding agents use the encrypted chat (src/private-chat-proxy/).
 *
 * What is proved, in order, before anything is sent:
 *   1. The hardware report is a genuine Intel TDX quote (signature chain to
 *      Intel's root, checked here with Intel's collateral).
 *   2. The report commits to a fresh random number made on this device and to
 *      the digest of the gateway's key list, so the list is this machine's and
 *      the report is new.
 *   3. The measured boot record replays to the report's value, and the
 *      software it names (the "compose hash") is what the machine started.
 *   4. That software belongs to the expected app and is on Phala's public
 *      allowlist, read from the app's contract on Base.
 *   5. The encryption key is in that proved key list.
 *
 * Not proved here: the operating-system image measurements, the key service's
 * own chain, the connection's TLS key (a browser cannot see it), or the
 * gateway's check of the model's enclave behind it.
 */

import {
	verifyComposeMeasurement,
	verifyQuote,
	verifyReportBinding,
} from "@phala/aci-verifier";
import {
	type ChatRequestBody,
	E2EE_ALGO,
	E2EE_VERSION,
	type E2eeBinding,
	fromHex,
	generateKeyPair,
	openChatReply,
	sealChatRequest,
	toHex,
} from "./e2ee-v2.js";
import type { ChatSecureConnection } from "./secure-types.js";

/** Phala's private AI gateway app. It is also the address of its contract on Base. */
const APP_ID = "89c51ab856bee41efe78c40309a4deb277a02a0f";
/** allowedComposeHashes(bytes32) */
const ALLOWLIST_SELECTOR = "0x2f6622e5";
const BASE_RPC = "https://mainnet.base.org";
/** Reports whose platform status is one of these are refused. */
const REFUSED_STATUS = /revoked/i;

type Report = Parameters<typeof verifyQuote>[0];

function fail(step: string, detail?: string): never {
	throw new Error(detail ? `${step}: ${detail}` : step);
}

function failedCheck(checks: { name: string; ok: boolean; detail?: string }[]) {
	const bad = checks.find((check) => !check.ok);
	return bad ? `${bad.name}${bad.detail ? ` (${bad.detail})` : ""}` : "";
}

/** One measured event from the boot record, already replayed by the verifier. */
function measuredEvent(report: Report, name: string): string | undefined {
	const log = (report.attestation.evidence as { event_log?: unknown })
		.event_log;
	if (typeof log !== "string") return undefined;
	const events = JSON.parse(log) as {
		imr?: number;
		event?: string;
		event_payload?: string;
	}[];
	const matches = events.filter((e) => e.imr === 3 && e.event === name);
	return matches.length === 1 ? matches[0].event_payload : undefined;
}

async function approvedOnChain(composeHash: string): Promise<boolean> {
	const response = await fetch(BASE_RPC, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			jsonrpc: "2.0",
			id: 1,
			method: "eth_call",
			params: [
				{ to: `0x${APP_ID}`, data: `${ALLOWLIST_SELECTOR}${composeHash}` },
				"latest",
			],
		}),
	});
	if (!response.ok) fail("The allowlist could not be read");
	const { result } = (await response.json()) as { result?: unknown };
	return typeof result === "string" && /^0x0{63}1$/.test(result);
}

/** Where the relay is and how this client signs in to it. */
export type PhalaRelayAccess = {
	/** The relay's base, such as https://chat.example/chat/e2e. */
	relay: string;
	/** Sign-in for the chat route: a browser sends its cookie, a CLI an API key. */
	signIn?: Pick<RequestInit, "credentials" | "headers">;
	fetchImpl?: typeof fetch;
};

/**
 * A fetch that seals each chat request to `gatewayKeyHex` and opens the reply,
 * whole or streamed. Only call it with a key that came out of a verified
 * report (connectPhala does); tests use it with a stand-in gateway.
 */
export function sealingFetch(
	access: PhalaRelayAccess,
	gatewayKeyHex: string,
): ChatSecureConnection["fetch"] {
	const relay = access.relay.replace(/\/+$/, "");
	const fetchImpl = access.fetchImpl ?? fetch;
	const gatewayKey = fromHex(gatewayKeyHex);
	return async function send(
		path: string,
		init: RequestInit = {},
	): Promise<Response> {
		if (typeof init.body !== "string") fail("Only JSON requests are sent");
		const body = JSON.parse(init.body) as ChatRequestBody;
		const e2ee: E2eeBinding = {
			model: body.model,
			nonce: toHex(crypto.getRandomValues(new Uint8Array(32))),
			ts: Math.floor(Date.now() / 1000),
		};
		const reply = await generateKeyPair();
		const sealed = await sealChatRequest(body, gatewayKey, e2ee);
		const response = await fetchImpl(`${relay}/v1/${path}`, {
			method: "POST",
			credentials: access.signIn?.credentials,
			signal: init.signal,
			headers: {
				...(access.signIn?.headers as Record<string, string> | undefined),
				"content-type": "application/json",
				accept: body.stream === true ? "text/event-stream" : "application/json",
				"x-e2ee-version": E2EE_VERSION,
				"x-client-pub-key": toHex(reply.publicKey),
				"x-model-pub-key": gatewayKeyHex,
				"x-e2ee-nonce": e2ee.nonce,
				"x-e2ee-timestamp": String(e2ee.ts),
			},
			body: JSON.stringify(sealed),
		});
		if (!response.ok || !response.body) return response;
		const headers = new Headers(response.headers);
		headers.delete("content-length");
		if (!response.headers.get("content-type")?.includes("event-stream")) {
			const opened = await openChatReply(
				(await response.json()) as Record<string, unknown>,
				reply.privateKey,
				e2ee,
			);
			return new Response(JSON.stringify(opened), { status: 200, headers });
		}
		// Streamed reply: open each event's sealed text and pass the event on.
		const decoder = new TextDecoder();
		const encoder = new TextEncoder();
		let pending = "";
		const opened = response.body.pipeThrough(
			new TransformStream<Uint8Array, Uint8Array>({
				async transform(chunk, controller) {
					pending += decoder.decode(chunk, { stream: true });
					const lines = pending.split("\n");
					pending = lines.pop() ?? "";
					for (const line of lines) {
						const data = line.startsWith("data:") ? line.slice(5).trim() : "";
						if (!data || data === "[DONE]") {
							controller.enqueue(encoder.encode(`${line}\n`));
							continue;
						}
						const event = await openChatReply(
							JSON.parse(data) as Record<string, unknown>,
							reply.privateKey,
							e2ee,
						);
						controller.enqueue(
							encoder.encode(`data: ${JSON.stringify(event)}\n`),
						);
					}
				},
				flush(controller) {
					if (pending) controller.enqueue(encoder.encode(pending));
				},
			}),
		);
		return new Response(opened, { status: 200, headers });
	};
}

/**
 * Proves the gateway's key belongs to verified hardware running an approved
 * release (every step listed at the top), then returns a fetch that seals chat
 * text to it.
 */
export async function connectPhala(
	access: PhalaRelayAccess,
): Promise<ChatSecureConnection> {
	const relay = access.relay.replace(/\/+$/, "");
	const fetchImpl = access.fetchImpl ?? fetch;
	const nonce = toHex(crypto.getRandomValues(new Uint8Array(32)));
	const fetched = await fetchImpl(`${relay}/attestation?nonce=${nonce}`, {
		credentials: access.signIn?.credentials,
	});
	if (!fetched.ok) fail("The hardware report could not be fetched");
	const report = (await fetched.json()) as Report;

	// 1. Genuine hardware. Intel's collateral comes through the relay; it is
	// signed by Intel, so the relay can withhold it but not forge it.
	const quote = await verifyQuote(report, `${relay}/pccs/`);
	if (!quote.ok) fail("The hardware report did not verify", quote.detail);
	if (REFUSED_STATUS.test(quote.status ?? ""))
		fail("The hardware's platform status is revoked");

	// 2. Fresh, and bound to this key list.
	const binding = await verifyReportBinding(report, nonce);
	if (!binding.ok || !binding.keyset)
		fail(
			"The report is not bound to this request",
			failedCheck(binding.checks),
		);

	// 3. The measured software.
	const measured = await verifyComposeMeasurement(report);
	if (!measured.ok || !measured.composeHash)
		fail("The boot record does not match", failedCheck(measured.checks));

	// 4. The expected app, at an approved release.
	if (measuredEvent(report, "app-id") !== APP_ID)
		fail("This is not the expected app");
	if (!(await approvedOnChain(measured.composeHash)))
		fail("This release is not on the public allowlist");

	// 5. The key, taken only from the proved list.
	const entry = binding.keyset.e2ee_public_keys?.find(
		(key) => key.algo === E2EE_ALGO,
	);
	if (!entry || !/^[0-9a-f]{64}$/.test(entry.public_key))
		fail("The gateway publishes no usable encryption key");
	const gatewayKeyHex = entry.public_key;

	const send = sealingFetch(access, gatewayKeyHex);

	return {
		fetch: send,
		facts: [
			["Hardware", `Intel TDX, status ${quote.status ?? "unknown"}`],
			["App", `0x${APP_ID}`],
			["Release", measured.composeHash],
			["Allowlist", "approved on Base, read just now"],
			["Key", entry.key_id],
			["Checked", new Date().toISOString()],
		],
		checked:
			"Checked on this device: Intel's signature on the hardware report, that the report is fresh and covers the gateway's key list, that the software it measured is the release it runs, that the release is on Phala's public allowlist, and that the encryption key is in that list.",
		notChecked:
			"Not checked: the operating-system image, the key service's own chain, and the gateway's check of the model's enclave. Text is readable inside Phala's gateway enclave, which passes it to the model's enclave.",
	};
}
