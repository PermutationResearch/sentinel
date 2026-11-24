import type { SearchResult } from "./types";

/** A link to a web page, or null for anything that is not one. */
export function webLink(raw: string): string | null {
	try {
		const url = new URL(raw);
		return url.protocol === "https:" || url.protocol === "http:"
			? url.toString()
			: null;
	} catch {
		return null;
	}
}

/** Tells the model to answer from the results and cite them by number. */
export function searchPrompt(results: SearchResult[]): string {
	if (results.length === 0)
		return "A web search for the user's last message found nothing. Say so, then answer from what you know and say that it does not come from the search.";
	const list = results
		.map(
			(result, index) =>
				`[${index + 1}] ${result.title}\n${result.url}\n${result.snippet}`,
		)
		.join("\n\n");
	return `Answer the user's last message using these web search results. Cite them inline by number, like [1] or [2][3], right after the facts they support. If they do not answer the question, say so.\n\n${list}`;
}
