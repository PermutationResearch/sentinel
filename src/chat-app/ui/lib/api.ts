/** Calls this server with the session cookie; JSON in, Response out. */
export async function api(
	path: string,
	body?: unknown,
	signal?: AbortSignal,
	method?: "DELETE",
): Promise<Response> {
	return fetch(path, {
		method: method ?? (body === undefined ? "GET" : "POST"),
		credentials: "same-origin",
		headers: { "content-type": "application/json" },
		body: body === undefined ? undefined : JSON.stringify(body),
		signal,
	});
}

/** The server's error message, or `fallback` when it gave none. */
export async function errorText(
	response: Response,
	fallback: string,
): Promise<string> {
	try {
		const body = (await response.json()) as { error?: unknown };
		return typeof body.error === "string" ? body.error : fallback;
	} catch {
		return fallback;
	}
}
