import { defineChain } from "viem";
import { arbitrum, base, mainnet, optimism, polygon } from "viem/chains";

const KNOWN = [base, mainnet, arbitrum, optimism, polygon];

export function chainForErc8004(chainId: number) {
	const hit = KNOWN.find((c) => c.id === chainId);
	if (hit) return hit;
	/**
	 * Custom chain: `rpcUrls.default` is a viem placeholder only.
	 * All real traffic must use an explicit `http(...)` transport (e.g. `RPC_URL` / `ERC8004_RPC_URL`).
	 */
	return defineChain({
		id: chainId,
		name: "custom",
		nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
		rpcUrls: { default: { http: ["http://127.0.0.1:1"] } },
	});
}
