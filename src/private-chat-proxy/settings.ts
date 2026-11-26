/**
 * Settings shared by the local helper's two entry points (the HTTP helper and
 * the MCP server), read from the environment:
 *   SEALED_URL      the Sealed server, https (http only for localhost)
 *   SEALED_API_KEY  the person's API key; it never leaves the helper
 *   SEALED_MODEL    the model the server serves (default: Phala's DeepSeek)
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
	const url = env.SEALED_URL?.trim();
	const apiKey = env.SEALED_API_KEY?.trim();
	if (!url) throw new Error("Set SEALED_URL to the Sealed server.");
	if (!apiKey) throw new Error("Set SEALED_API_KEY to your API key.");
	const origin = new URL(url);
	const local = ["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname);
	if (origin.protocol !== "https:" && !(local && origin.protocol === "http:"))
		throw new Error("SEALED_URL must be https (http only for a local server).");
	return {
		model: env.SEALED_MODEL?.trim() || FREE_CHAT_PROVIDER_PRESETS.phala.model,
		connect: () =>
			connectPhala({
				relay: `${origin.origin}/chat/e2e`,
				signIn: { headers: { authorization: `Bearer ${apiKey}` } },
			}),
	};
}
