/**
 * Which model provider free chat uses, read from settings.
 *
 * The presets are providers that serve DeepSeek V4.1 Flash inside
 * confidential hardware (AMD SEV-SNP or Intel TDX with NVIDIA GPUs). Their
 * addresses and model ids were read from each vendor's documentation on
 * 2026-11-20; check the vendor's model list before relying on an id.
 *
 * Choosing one of these puts the model on that hardware. It does not by
 * itself prove anything to a user: this server calls the provider over plain
 * HTTPS, verifies no attestation, and sees every prompt. Verification and
 * end-to-end encryption need the vendor's own client and are not done here.
 */

import type { ChatRelayProvider } from "./routes/chat-relay.js";
import type { FreeChatUpstream } from "./routes/free-chat.js";

export const FREE_CHAT_PROVIDER_PRESETS: Record<
	string,
	{ baseUrl: string; model: string }
> = {
	tinfoil: {
		baseUrl: "https://inference.tinfoil.sh/v1",
		model: "deepseek-v4-1-flash",
	},
	phala: {
		baseUrl: "https://inference.phala.com/v1",
		model: "deepseek/deepseek-v4.1-flash-1017",
	},
	// NEAR's similarly named "deepseek/…" ids are its non-private tier.
	near: {
		baseUrl: "https://cloud-api.near.ai/v1",
		model: "deepseek-ai/DeepSeek-V4.1-Flash-1017",
	},
};

/**
 * The configured provider, or undefined when chat should answer 503.
 * FREE_CHAT_PROVIDER names a preset; FREE_CHAT_UPSTREAM_BASE_URL and
 * FREE_CHAT_MODEL override it or stand alone. The key is always required.
 */
export function freeChatUpstreamFromEnv(
	env: Record<string, string | undefined>,
): FreeChatUpstream | undefined {
	const provider = env.FREE_CHAT_PROVIDER?.trim().toLowerCase();
	const preset = provider ? FREE_CHAT_PROVIDER_PRESETS[provider] : undefined;
	if (provider && !preset)
		throw new Error(
			`FREE_CHAT_PROVIDER must be one of: ${Object.keys(FREE_CHAT_PROVIDER_PRESETS).join(", ")}`,
		);
	const baseUrl = env.FREE_CHAT_UPSTREAM_BASE_URL?.trim() || preset?.baseUrl;
	const model = env.FREE_CHAT_MODEL?.trim() || preset?.model;
	const apiKey = env.FREE_CHAT_UPSTREAM_API_KEY?.trim();
	return baseUrl && model && apiKey ? { baseUrl, apiKey, model } : undefined;
}

/**
 * The encrypted relay's provider, or undefined when it is off.
 *
 * It is on whenever the provider is Tinfoil, the one preset with a documented
 * way for a relay to carry chats it cannot read. Browsers then verify the
 * enclave and encrypt to it, and this server never receives chat text.
 */
export function freeChatRelayFromEnv(
	env: Record<string, string | undefined>,
): ChatRelayProvider | undefined {
	if (env.FREE_CHAT_PROVIDER?.trim().toLowerCase() !== "tinfoil")
		return undefined;
	const apiKey = env.FREE_CHAT_UPSTREAM_API_KEY?.trim();
	if (!apiKey) return undefined;
	return {
		apiKey,
		model:
			env.FREE_CHAT_MODEL?.trim() || FREE_CHAT_PROVIDER_PRESETS.tinfoil.model,
		attestationUrl: "https://atc.tinfoil.sh/attestation",
		enclaveDomain: "tinfoil.sh",
	};
}
