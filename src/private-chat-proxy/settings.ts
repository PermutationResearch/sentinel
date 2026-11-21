/**
 * Settings shared by the local helper's two entry points (the HTTP helper and
 * the MCP server), read from the environment:
 *   PRIVATE_CHAT_URL      the Private Chat server, https (http only for localhost)
 *   PRIVATE_CHAT_API_KEY  the person's API key; it never leaves the helper
 *   PRIVATE_CHAT_MODEL    the model the server serves (default: Phala's DeepSeek)
 */

import { connectPhala } from "../chat-app/phala-connect.js";
import type { ChatSecureConnection } from "../chat-app/secure-types.js";
import { FREE_CHAT_PROVIDER_PRESETS } from "../chat-provider.js";

export type HelperSettings = {
	model: string;
	connect: () => Promise<ChatSecureConnection>;
};

/** Reads the settings, or throws a message naming what is missing or wrong. */
export function helperSettings(
	env: Record<string, string | undefined>,
): HelperSettings {
	const url = env.PRIVATE_CHAT_URL?.trim();
	const apiKey = env.PRIVATE_CHAT_API_KEY?.trim();
	if (!url) throw new Error("Set PRIVATE_CHAT_URL to the Private Chat server.");
	if (!apiKey) throw new Error("Set PRIVATE_CHAT_API_KEY to your API key.");
	const origin = new URL(url);
	const local = ["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname);
	if (origin.protocol !== "https:" && !(local && origin.protocol === "http:"))
		throw new Error(
			"PRIVATE_CHAT_URL must be https (http only for a local server).",
		);
	return {
		model:
			env.PRIVATE_CHAT_MODEL?.trim() || FREE_CHAT_PROVIDER_PRESETS.phala.model,
		connect: () =>
			connectPhala({
				relay: `${origin.origin}/chat/e2e`,
				signIn: { headers: { authorization: `Bearer ${apiKey}` } },
			}),
	};
}
