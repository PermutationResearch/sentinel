/**
 * Which model provider free chat uses, read from settings.
 *
 * The presets are providers that serve DeepSeek V4.1 Flash inside
 * confidential hardware (AMD SEV-SNP or Intel TDX with NVIDIA GPUs). Their
 * addresses and model ids were read from each vendor's documentation on
 * 2026-11-20; check the vendor's model list before relying on an id.
 *
 * Choosing one of these puts the model on that hardware. For Tinfoil and Phala
 * the chat page also verifies the hardware and encrypts in the browser (see
 * freeChatRelayFromEnv). For NEAR, or any provider named by address, this
 * server calls it over plain HTTPS, verifies nothing, and sees every prompt.
 */

import type { ChatRelayProvider } from "./routes/chat-relay.js";
import type { PhalaRelayProvider } from "./routes/chat-relay-phala.js";
import type { FreeChatUpstream } from "./routes/free-chat.js";

export const FREE_CHAT_PROVIDER_PRESETS: Record<
	string,
	{ baseUrl: string; model: string }
> = {
	tinfoil: {
		baseUrl: "https://inference.tinfoil.sh/v1",
		model: "deepseek-v4-1-flash",
	},
	// Phala's own enclave serves this variant. Its plain "deepseek/…-1017" id
	// may instead be routed to another provider's enclave.
	phala: {
		baseUrl: "https://inference.phala.com/v1",
		model: "phala/deepseek-v4.1-flash-1017-uncensored",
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
 * It is on for the providers with a documented way to carry chats this server
 * cannot read: Tinfoil (the whole request body is encrypted) and Phala (each
 * message's text is). Browsers then verify the hardware and encrypt to it, and
 * this server never receives chat text.
 */
export function freeChatRelayFromEnv(
	env: Record<string, string | undefined>,
): ChatRelayProvider | PhalaRelayProvider | undefined {
	const provider = env.FREE_CHAT_PROVIDER?.trim().toLowerCase();
	const apiKey = env.FREE_CHAT_UPSTREAM_API_KEY?.trim();
	if (!apiKey) return undefined;
	if (provider === "tinfoil")
		return {
			kind: "tinfoil",
			apiKey,
			model:
				env.FREE_CHAT_MODEL?.trim() || FREE_CHAT_PROVIDER_PRESETS.tinfoil.model,
			attestationUrl: "https://atc.tinfoil.sh/attestation",
			enclaveDomain: "tinfoil.sh",
		};
	if (provider === "phala")
		return {
			kind: "phala",
			apiKey,
			model:
				env.FREE_CHAT_MODEL?.trim() || FREE_CHAT_PROVIDER_PRESETS.phala.model,
			baseUrl: FREE_CHAT_PROVIDER_PRESETS.phala.baseUrl,
			pccsUrl: "https://pccs.phala.network",
		};
	return undefined;
}
