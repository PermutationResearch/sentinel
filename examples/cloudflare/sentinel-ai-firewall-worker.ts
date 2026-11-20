export interface Env {
	SENTINEL_BASE_URL: string;
	SENTINEL_CLIENT_ID: string;
	SENTINEL_API_KEY: string;
	SENTINEL_DEFAULT_MODE?: "observe" | "block";
}

const FAIL_CLOSED_PREFIXES = ["/admin/", "/export/", "/tools/"];

function shouldFailClosed(pathname: string): boolean {
	return FAIL_CLOSED_PREFIXES.some(
		(prefix) => pathname === prefix.slice(0, -1) || pathname.startsWith(prefix),
	);
}

function copySafeHeaders(request: Request): Headers {
	const headers = new Headers(request.headers);
	for (const name of [
		"authorization",
		"cookie",
		"cf-connecting-ip",
		"x-forwarded-for",
		"x-real-ip",
	]) {
		headers.delete(name);
	}
	return headers;
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		const incoming = new URL(request.url);
		const sentinel = new URL(env.SENTINEL_BASE_URL);
		sentinel.pathname = `/proxy/${encodeURIComponent(env.SENTINEL_CLIENT_ID)}${incoming.pathname}`;
		sentinel.search = incoming.search;

		const headers = copySafeHeaders(request);
		headers.set("x-api-key", env.SENTINEL_API_KEY);
		headers.set("x-sentinel-route", incoming.pathname);
		headers.set("x-sentinel-edge", "cloudflare-worker");
		headers.set("x-sentinel-mode", env.SENTINEL_DEFAULT_MODE ?? "observe");

		try {
			const response = await fetch(sentinel, {
				method: request.method,
				headers,
				body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
				redirect: "manual",
			});
			const out = new Response(response.body, response);
			out.headers.set(
				"x-sentinel-edge-policy",
				shouldFailClosed(incoming.pathname) ? "fail-closed" : "fail-open",
			);
			return out;
		} catch (err) {
			if (shouldFailClosed(incoming.pathname)) {
				return Response.json(
					{
						error: "Sentinel unavailable for sensitive AI route",
						route: incoming.pathname,
						failClosed: true,
					},
					{ status: 503 },
				);
			}
			return fetch(request);
		}
	},
};
