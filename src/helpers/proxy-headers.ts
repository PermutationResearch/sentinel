import { createHash } from "node:crypto";

export function buildRelayCacheVariant(
	headers: Record<string, string>,
	secretHeaderName: string,
): string {
	const secretHeader = secretHeaderName.toLowerCase();
	const entries = Object.entries(headers)
		.filter(([key]) => key.toLowerCase() !== secretHeader)
		.sort(([a], [b]) => a.localeCompare(b));
	return createHash("sha256").update(JSON.stringify(entries)).digest("hex");
}

export function shouldCacheRelayResponse(upstream: Response): boolean {
	if (upstream.headers.has("set-cookie")) return false;
	const cacheControl =
		upstream.headers.get("cache-control")?.toLowerCase() ?? "";
	return (
		!cacheControl.includes("private") && !cacheControl.includes("no-store")
	);
}

export const PROXY_DROP_REQUEST_HEADERS = new Set([
	"host",
	"content-length",
	"transfer-encoding",
	"connection",
	"cookie",
	"accept-encoding",
	"x-api-key",
	"authorization",
	"x-admin",
	"x-internal-service",
	"x-internal-token",
	"x-original-url",
	"x-rewrite-url",
	"x-forwarded-for",
	"x-real-ip",
	"x-real-client-ip",
	"x-cluster-client-ip",
	"x-forwarded-host",
	"x-forwarded-proto",
	"x-forwarded-scheme",
	"cf-connecting-ip",
	"true-client-ip",
]);

export const PROXY_DROP_RESPONSE_HEADERS = new Set([
	"transfer-encoding",
	"connection",
	"content-encoding",
	"content-length",
]);

export function proxyHeaderAllowed(name: string): boolean {
	const lower = name.toLowerCase();
	if (PROXY_DROP_REQUEST_HEADERS.has(lower)) return false;
	if (lower.startsWith("x-forwarded-") || lower.startsWith("cf-")) return false;
	if (lower.startsWith("x-sentinel-") || lower.startsWith("x-rep-"))
		return false;
	// Block cloud provider / service mesh internal headers
	if (
		lower.startsWith("x-envoy-") ||
		lower.startsWith("x-amzn-") ||
		lower.startsWith("x-goog-")
	)
		return false;
	return true;
}

export function buildForwardHeaders(
	headers: Record<string, string>,
): Record<string, string> {
	const forwardHeaders: Record<string, string> = {};
	for (const [key, value] of Object.entries(headers)) {
		if (proxyHeaderAllowed(key)) forwardHeaders[key] = value;
	}
	return forwardHeaders;
}

export class RequestTooLargeError extends Error {}

export async function readRequestBodyLimited(
	req: Request,
	maxBytes: number,
): Promise<string> {
	const contentLength = Number(req.headers.get("content-length") ?? 0);
	if (Number.isFinite(contentLength) && contentLength > maxBytes) {
		throw new RequestTooLargeError(
			`JSON body exceeds limit (${maxBytes} bytes)`,
		);
	}
	if (!req.body) return "";
	const reader = req.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	while (true) {
		const { done, value } = await reader.read();
		if (done) break;
		if (!value) continue;
		total += value.byteLength;
		if (total > maxBytes) {
			try {
				await reader.cancel();
			} catch {
				/* ignore */
			}
			throw new RequestTooLargeError(
				`JSON body exceeds limit (${maxBytes} bytes)`,
			);
		}
		chunks.push(value);
	}
	const body = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		body.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return new TextDecoder().decode(body);
}
