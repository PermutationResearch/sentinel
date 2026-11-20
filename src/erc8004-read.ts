import { type Address, createPublicClient, getAddress, http } from "viem";
import { REPUTATION_REGISTRY_ABI } from "./erc8004-abi.js";
import { chainForErc8004 } from "./erc8004-chains.js";

/** Decimal uint256 string as used on-chain for ERC-8004 agent ids (not the API's internal numeric id). */
export function parseErc8004AgentId(raw: string): bigint {
	const t = raw.trim();
	if (!t) throw new Error("agentId required");
	if (!/^\d+$/.test(t))
		throw new Error("agentId must be a decimal uint256 string");
	return BigInt(t);
}

export function parseSummaryClientAddresses(
	csv: string | undefined,
): Address[] | null {
	if (!csv?.trim()) return null;
	const parts = csv
		.split(",")
		.map((s) => s.trim())
		.filter(Boolean);
	if (parts.length === 0) return null;
	return parts.map((p) => getAddress(p as Address));
}

export type Erc8004Summary = {
	agentId: string;
	clientAddresses: string[];
	tag1: string;
	tag2: string;
	count: string;
	summaryValue: string;
	summaryValueDecimals: number;
};

export async function readErc8004Summary(opts: {
	rpcUrl: string;
	registry: Address;
	chainId: number;
	agentId: bigint;
	tag1: string;
	tag2: string;
	clientAddressesOverride?: Address[] | null;
}): Promise<Erc8004Summary> {
	const chain = chainForErc8004(opts.chainId);
	const client = createPublicClient({ chain, transport: http(opts.rpcUrl) });
	const clients =
		opts.clientAddressesOverride && opts.clientAddressesOverride.length > 0
			? opts.clientAddressesOverride
			: await client.readContract({
					address: opts.registry,
					abi: REPUTATION_REGISTRY_ABI,
					functionName: "getClients",
					args: [opts.agentId],
				});

	if (clients.length === 0) {
		return {
			agentId: opts.agentId.toString(),
			clientAddresses: [],
			tag1: opts.tag1,
			tag2: opts.tag2,
			count: "0",
			summaryValue: "0",
			summaryValueDecimals: 0,
		};
	}

	const [count, summaryValue, summaryValueDecimals] = await client.readContract(
		{
			address: opts.registry,
			abi: REPUTATION_REGISTRY_ABI,
			functionName: "getSummary",
			args: [opts.agentId, clients, opts.tag1, opts.tag2],
		},
	);

	return {
		agentId: opts.agentId.toString(),
		clientAddresses: clients.map((a) => a),
		tag1: opts.tag1,
		tag2: opts.tag2,
		count: count.toString(),
		summaryValue: summaryValue.toString(),
		summaryValueDecimals,
	};
}
