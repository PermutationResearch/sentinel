import type { Context } from "hono";
import { createPublicClient, createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
	ERC8004_REQUIRE_MAPPING_FOR_EVM,
	EVM_CHAIN_ID,
	PRIVATE_KEY,
	REPUTATION_ADDR,
	RPC_URL,
	USE_EVM_BACKEND,
} from "../config.js";
import { chainForErc8004 } from "../erc8004-chains.js";
import { getMappedErc8004AgentId } from "../erc8004-mapping-store.js";
import type { HonoEnv } from "../types.js";
import type { User } from "../user-types.js";

// ─── EVM client setup ────────────────────────────────────────────────────────

const evmChain = USE_EVM_BACKEND ? chainForErc8004(EVM_CHAIN_ID) : null;
export const account =
	USE_EVM_BACKEND && PRIVATE_KEY ? privateKeyToAccount(PRIVATE_KEY) : null;

const publicClient =
	USE_EVM_BACKEND && RPC_URL && evmChain
		? createPublicClient({ chain: evmChain, transport: http(RPC_URL) })
		: null;
const walletClient =
	USE_EVM_BACKEND && RPC_URL && account && evmChain
		? createWalletClient({ chain: evmChain, transport: http(RPC_URL), account })
		: null;

// ─── Context helpers ─────────────────────────────────────────────────────────

export function requireUserFromContext(c: Context<HonoEnv>): User {
	const user = c.get("user");
	if (!user) throw new Error("Authenticated user context missing");
	return user;
}

export function requirePublicClient() {
	if (!publicClient) throw new Error("EVM public client is not configured");
	return publicClient;
}

export function requireWalletClient() {
	if (!walletClient) throw new Error("EVM wallet client is not configured");
	return walletClient;
}

export function requireReputationRegistryAddress() {
	if (!REPUTATION_ADDR)
		throw new Error("REPUTATION_REGISTRY is required for EVM backend");
	return REPUTATION_ADDR;
}

// ─── Int128 clamping ─────────────────────────────────────────────────────────

export const I128_MAX = 170141183460469231731687303715884105727n;
export const I128_MIN = -170141183460469231731687303715884105728n;

export function clampInt128(n: bigint): bigint {
	if (n > I128_MAX) return I128_MAX;
	if (n < I128_MIN) return I128_MIN;
	return n;
}

// ─── ERC-8004 agent id resolution ────────────────────────────────────────────

/** Internal FNV agentId → ERC-8004 on-chain agent id (or legacy raw uint256). */
export async function resolveEvmReputationAgentId(
	internalAgentId: number,
): Promise<bigint> {
	const mapped = await getMappedErc8004AgentId(internalAgentId);
	if (mapped !== null) return mapped;
	if (ERC8004_REQUIRE_MAPPING_FOR_EVM) {
		throw new Error(
			"ERC-8004 on-chain agent id lacks an active provider-verified portable identity binding",
		);
	}
	return BigInt(internalAgentId);
}

// ─── Dev mock blockchain ─────────────────────────────────────────────────────

export const devChain = new Map<number, { count: number; total: number }>();

export const mockGetSummary = async (id: bigint) => {
	const e = devChain.get(Number(id)) ?? { count: 0, total: 0 };
	return [BigInt(e.count), BigInt(e.total), 0] as const;
};

export const mockWrite = async (id: number, v: number) => {
	const e = devChain.get(id) ?? { count: 0, total: 0 };
	devChain.set(id, { count: e.count + 1, total: e.total + v });
	return `0xDEV_${Date.now().toString(16)}` as `0x${string}`;
};
