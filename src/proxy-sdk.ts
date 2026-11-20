/**
 * Lightweight helper for client projects:
 * fetch and rotate short-lived scoped proxy tokens from env-configured owner key.
 */

export type ScopedTokenOptions = {
	baseUrl: string;
	ownerApiKey: string;
	clientId: string;
	ttlSeconds?: number;
	scopes?: string[];
	environment?: string;
	label?: string;
};

export async function mintScopedProxyToken(opts: ScopedTokenOptions): Promise<{
	token: string;
	tokenId: string;
	expiresAt: string;
	scopes: string[];
}> {
	const res = await fetch(
		`${opts.baseUrl.replace(/\/$/, "")}/proxy/${opts.clientId}/tokens`,
		{
			method: "POST",
			headers: {
				"x-api-key": opts.ownerApiKey,
				"Content-Type": "application/json",
			},
			body: JSON.stringify({
				ttlSeconds: opts.ttlSeconds,
				scopes: opts.scopes,
				environment: opts.environment,
				label: opts.label,
			}),
		},
	);
	if (!res.ok) {
		const body = await res.text().catch(() => "");
		throw new Error(`Token mint failed (${res.status}): ${body}`);
	}
	return res.json();
}

export async function mintScopedProxyTokenFromEnv(): Promise<string> {
	const baseUrl =
		process.env.REPUTATION_PROXY_BASE_URL ?? "http://localhost:8000";
	const ownerApiKey = process.env.REPUTATION_OWNER_API_KEY ?? "";
	const clientId = process.env.REPUTATION_PROXY_CLIENT_ID ?? "";
	if (!ownerApiKey || !clientId) {
		throw new Error(
			"Missing env vars: REPUTATION_OWNER_API_KEY and REPUTATION_PROXY_CLIENT_ID",
		);
	}
	const out = await mintScopedProxyToken({
		baseUrl,
		ownerApiKey,
		clientId,
		ttlSeconds: Number(process.env.REPUTATION_PROXY_TTL_SECONDS ?? 86400),
	});
	return out.token;
}
