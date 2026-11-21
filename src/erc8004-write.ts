import type { Address } from "viem";
import { REPUTATION_REGISTRY_ABI } from "./erc8004-abi.js";

type Erc8004PublicClient = {
	waitForTransactionReceipt(opts: {
		hash: `0x${string}`;
		confirmations: number;
		timeout: number;
	}): Promise<{ status: "success" | "reverted" }>;
	simulateContract(
		opts: Record<string, unknown>,
	): Promise<{ request: Record<string, unknown> }>;
};

type Erc8004WalletClient = {
	account?: unknown;
	writeContract(request: Record<string, unknown>): Promise<`0x${string}`>;
};

const ZERO32 = `0x${"00".repeat(32)}` as `0x${string}`;

/** A numeric setting; unset, blank or non-numeric values use the fallback. */
function numberSetting(name: string, fallback: number): number {
	const raw = process.env[name]?.trim();
	if (!raw) return fallback;
	const value = Number(raw);
	return Number.isFinite(value) ? value : fallback;
}

const TX_CONFIRMATIONS = Math.max(
	1,
	numberSetting("ERC8004_TX_CONFIRMATIONS", 1),
);
const RECEIPT_TIMEOUT_MS = Math.max(
	30_000,
	numberSetting("ERC8004_TX_RECEIPT_TIMEOUT_MS", 180_000),
);
const MAX_TAG_CHARS = Math.min(
	512,
	Math.max(32, numberSetting("ERC8004_FEEDBACK_TAG_MAX", 128)),
);
const MAX_URI_CHARS = Math.min(
	4096,
	Math.max(256, numberSetting("ERC8004_FEEDBACK_URI_MAX", 2048)),
);
const MAX_ENDPOINT_CHARS = Math.min(
	4096,
	Math.max(64, numberSetting("ERC8004_ENDPOINT_MAX", 2048)),
);

/** The limits this module applies to ERC-8004 writes, after reading settings. */
export function erc8004WriteLimits() {
	return {
		txConfirmations: TX_CONFIRMATIONS,
		receiptTimeoutMs: RECEIPT_TIMEOUT_MS,
		maxTagChars: MAX_TAG_CHARS,
		maxUriChars: MAX_URI_CHARS,
		maxEndpointChars: MAX_ENDPOINT_CHARS,
	};
}

function sleepMs(ms: number): Promise<void> {
	return new Promise((r) => setTimeout(r, ms));
}

function applyFeeCaps<
	T extends { maxFeePerGas?: bigint; maxPriorityFeePerGas?: bigint },
>(request: T): T {
	const maxFeeGwei = process.env.ERC8004_MAX_FEE_PER_GAS_GWEI?.trim();
	const maxPrioGwei = process.env.ERC8004_MAX_PRIORITY_FEE_GWEI?.trim();
	if (!maxFeeGwei && !maxPrioGwei) return request;
	const out = { ...request } as T & {
		maxFeePerGas?: bigint;
		maxPriorityFeePerGas?: bigint;
	};
	if (maxFeeGwei) {
		const cap = BigInt(Math.floor(Number(maxFeeGwei) * 1e9));
		if (!out.maxFeePerGas || out.maxFeePerGas > cap) out.maxFeePerGas = cap;
	}
	if (maxPrioGwei) {
		const cap = BigInt(Math.floor(Number(maxPrioGwei) * 1e9));
		if (!out.maxPriorityFeePerGas || out.maxPriorityFeePerGas > cap)
			out.maxPriorityFeePerGas = cap;
	}
	return out as T;
}

/** EIP-8004 `giveFeedback` with bounded retries; never sends a second write if a tx hash was already submitted. */
export async function writeGiveFeedbackErc8004(opts: {
	/** Typed loosely to avoid duplicate viem client generic incompatibilities across packages. */
	publicClient: Erc8004PublicClient;
	walletClient: Erc8004WalletClient;
	registry: Address;
	agentId: bigint;
	value: bigint;
	valueDecimals: number;
	tag1: string;
	tag2: string;
	endpoint: string;
	feedbackURI: string;
	feedbackHash?: `0x${string}`;
	maxRetries: number;
	/** Called with the tx hash immediately after writeContract succeeds, before awaiting receipt. Use for durable persistence so a crash-restart can resume instead of resubmitting. */
	onTxSubmitted?: (hash: `0x${string}`) => Promise<void>;
	/** Called at start to retrieve a previously submitted but unconfirmed tx hash (crash-resume). Return null if none. */
	getSubmittedTx?: () => Promise<`0x${string}` | null>;
}): Promise<`0x${string}`> {
	const hash = opts.feedbackHash ?? ZERO32;
	const account = opts.walletClient.account;
	if (!account) throw new Error("walletClient.account required");

	// Resume a previously submitted tx if the caller can supply one (crash-restart safety).
	let submittedTx: `0x${string}` | null = opts.getSubmittedTx
		? await opts.getSubmittedTx()
		: null;
	let lastErr: unknown;

	for (let attempt = 0; attempt < opts.maxRetries; attempt++) {
		try {
			if (submittedTx) {
				const receipt = await opts.publicClient.waitForTransactionReceipt({
					hash: submittedTx,
					confirmations: TX_CONFIRMATIONS,
					timeout: RECEIPT_TIMEOUT_MS,
				});
				if (receipt.status === "reverted") {
					submittedTx = null;
					throw new Error("giveFeedback transaction reverted");
				}
				return submittedTx;
			}

			const tag1 = opts.tag1.slice(0, MAX_TAG_CHARS);
			const tag2 = opts.tag2.slice(0, MAX_TAG_CHARS);
			const endpoint = opts.endpoint.slice(0, MAX_ENDPOINT_CHARS);
			const feedbackURI = opts.feedbackURI.slice(0, MAX_URI_CHARS);
			const { request } = await opts.publicClient.simulateContract({
				address: opts.registry,
				abi: REPUTATION_REGISTRY_ABI,
				functionName: "giveFeedback",
				args: [
					opts.agentId,
					opts.value,
					opts.valueDecimals,
					tag1,
					tag2,
					endpoint,
					feedbackURI,
					hash,
				],
				account,
			});

			const txHash = await opts.walletClient.writeContract(
				applyFeeCaps(request),
			);
			submittedTx = txHash;
			// Persist before awaiting receipt — prevents double-submission on crash/restart.
			if (opts.onTxSubmitted) await opts.onTxSubmitted(txHash).catch(() => {});

			const receipt = await opts.publicClient.waitForTransactionReceipt({
				hash: txHash,
				confirmations: TX_CONFIRMATIONS,
				timeout: RECEIPT_TIMEOUT_MS,
			});
			if (receipt.status === "reverted") {
				submittedTx = null;
				throw new Error("giveFeedback transaction reverted");
			}
			return txHash;
		} catch (e) {
			lastErr = e;
			if (attempt < opts.maxRetries - 1) {
				await sleepMs(400 * (attempt + 1));
			}
		}
	}

	throw lastErr;
}
