/**
 * Reads a chat completion: server-sent events with text deltas, or one JSON
 * answer. `onText` gets the whole reply so far after each piece.
 */
export async function readReply(
	response: Response,
	onText: (text: string) => void,
): Promise<string> {
	if (!response.headers.get("content-type")?.includes("event-stream")) {
		const body = (await response.json()) as {
			choices?: { message?: { content?: string } }[];
		};
		const text = body.choices?.[0]?.message?.content ?? "";
		onText(text);
		return text;
	}
	const reader = response.body?.getReader();
	if (!reader) return "";
	const decoder = new TextDecoder();
	let pending = "";
	let text = "";
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		pending += decoder.decode(value, { stream: true });
		const lines = pending.split("\n");
		pending = lines.pop() ?? "";
		for (const line of lines) {
			if (!line.startsWith("data:")) continue;
			const data = line.slice(5).trim();
			if (!data || data === "[DONE]") continue;
			try {
				const chunk = JSON.parse(data) as {
					choices?: { delta?: { content?: string } }[];
				};
				text += chunk.choices?.[0]?.delta?.content ?? "";
			} catch {
				// A partial or non-JSON line: skip it.
			}
		}
		onText(text);
	}
	return text;
}
