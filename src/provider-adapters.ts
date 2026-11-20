export const PROVIDER_ADAPTER_IDS = [
	"generic-json",
	"openai",
	"anthropic",
	"graphql",
] as const;

export type ProviderAdapterId = (typeof PROVIDER_ADAPTER_IDS)[number];

type ProviderAdapter = {
	id: ProviderAdapterId;
	label: string;
	promptFields: string[];
};

const PROVIDER_ADAPTERS: Record<ProviderAdapterId, ProviderAdapter> = {
	"generic-json": {
		id: "generic-json",
		label: "Generic JSON API",
		promptFields: ["prompt", "input", "text", "query", "content", "messages"],
	},
	openai: {
		id: "openai",
		label: "OpenAI-compatible chat/completions",
		promptFields: ["messages", "input", "prompt", "content", "text"],
	},
	anthropic: {
		id: "anthropic",
		label: "Anthropic Messages API",
		promptFields: ["messages", "system", "input", "prompt", "content", "text"],
	},
	graphql: {
		id: "graphql",
		label: "GraphQL JSON transport",
		promptFields: ["variables", "query", "operationName"],
	},
};

export function providerAdapterInfo(id: ProviderAdapterId): ProviderAdapter {
	return PROVIDER_ADAPTERS[id];
}

export function normalizeProviderAdapter(value: unknown): ProviderAdapterId {
	if (
		typeof value === "string" &&
		(PROVIDER_ADAPTER_IDS as readonly string[]).includes(value)
	) {
		return value as ProviderAdapterId;
	}
	return "generic-json";
}

export function providerAdapterPromptFields(id: ProviderAdapterId): string[] {
	return [...PROVIDER_ADAPTERS[id].promptFields];
}
