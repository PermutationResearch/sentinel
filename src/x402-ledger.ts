import type { PaymentRequirements, SettleResponse } from "@x402/core/types";

/** Convert facilitator settlement amount (atomic units) to USD cents; assumes stablecoin ≈ USD. */
export function settleToUsdCents(
	settle: SettleResponse,
	requirements: PaymentRequirements,
	assetDecimals: number,
): number | null {
	const raw = settle.amount ?? requirements.amount;
	if (!raw) return null;
	try {
		const atomic = BigInt(raw);
		const dec = Math.min(Math.max(assetDecimals, 0), 36);
		const scale = 10n ** BigInt(dec);
		const cents = (atomic * 100n) / scale;
		if (cents > BigInt(Number.MAX_SAFE_INTEGER)) return null;
		const n = Number(cents);
		if (!Number.isFinite(n)) return null;
		return Math.max(0, n);
	} catch {
		return null;
	}
}
