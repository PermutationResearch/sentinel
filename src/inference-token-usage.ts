export type TokenUsage = {
	prompt_tokens: number;
	completion_tokens: number;
	total_tokens: number;
};

/** Parse OpenAI-style usage from a JSON response without loading billing state. */
export function parseTokenUsage(bodyText: string): TokenUsage | null {
	try {
		const parsed = JSON.parse(bodyText) as { usage?: Partial<TokenUsage> };
		const usage = parsed.usage;
		if (!usage || typeof usage.total_tokens !== "number") return null;
		return {
			prompt_tokens: Number(usage.prompt_tokens ?? 0),
			completion_tokens: Number(usage.completion_tokens ?? 0),
			total_tokens: usage.total_tokens,
		};
	} catch {
		return null;
	}
}

/** Accumulate usage from SSE stream chunks (the final chunk often has usage). */
export function parseTokenUsageFromSseChunks(
	chunks: string,
): TokenUsage | null {
	for (const line of chunks.split("\n")) {
		if (!line.startsWith("data: ")) continue;
		const payload = line.slice(6).trim();
		if (payload === "[DONE]") continue;
		const usage = parseTokenUsage(payload);
		if (usage) return usage;
	}
	return null;
}
