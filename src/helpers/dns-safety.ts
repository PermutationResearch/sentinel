import { lookup } from "node:dns/promises";
import type { OutgoingHttpHeaders } from "node:http";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import { DEV_MODE, WEBHOOK_HOST_ALLOWLIST } from "../config.js";

export function isPrivateOrLocalIp(ip: string): boolean {
	const normalized = ip.toLowerCase();
	if (normalized === "::1" || normalized === "::") return true;
	if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true; // ULA fc00::/7
	if (
		normalized.startsWith("fe8") ||
		normalized.startsWith("fe9") ||
		normalized.startsWith("fea") ||
		normalized.startsWith("feb")
	)
		return true; // fe80::/10

	// Teredo addresses (2001:0000::/32) embed IPv4 — extract and check the server/client IPs
	if (normalized.startsWith("2001:0000:") || normalized.startsWith("2001:0:")) {
		const parts = normalized.split(":");
		// Teredo client IPv4 is the last 32 bits (XOR'd with 0xFFFFFFFF in the standard,
		// but the server IPv4 at bits 32-63 can also be private). Block all Teredo.
		if (parts.length >= 4) return true;
	}

	const v4mapped = normalized.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
	if (v4mapped) return isPrivateOrLocalIp(v4mapped[1]);

	// Deprecated IPv4-compatible format ::a.b.c.d
	const v4compat = normalized.match(/^::(\d{1,3}(?:\.\d{1,3}){3})$/);
	if (v4compat) return isPrivateOrLocalIp(v4compat[1]);

	if (isIP(ip) !== 4) return false;
	const [a, b] = ip.split(".").map((n) => Number(n));
	if (a === 10 || a === 127 || a === 0) return true;
	if (a === 169 && b === 254) return true;
	if (a === 172 && b >= 16 && b <= 31) return true;
	if (a === 192 && b === 168) return true;
	if (a === 100 && b >= 64 && b <= 127) return true; // carrier-grade NAT
	if (a === 198 && (b === 18 || b === 19)) return true; // benchmark/testing range
	return false;
}

export async function revalidateOutboundHostname(
	hostname: string,
	kind: "webhook" | "proxy",
): Promise<void> {
	await resolveValidatedOutboundAddresses(hostname, kind);
}

export async function lookupValidatedOutboundAddresses(
	hostname: string,
	kind: "webhook" | "proxy" | "probe",
): Promise<string[]> {
	const host = hostname.toLowerCase();
	const localName =
		host === "localhost" ||
		host.endsWith(".localhost") ||
		host.endsWith(".local");
	if (localName && (!DEV_MODE || (kind !== "proxy" && kind !== "probe"))) {
		throw new Error("Target cannot point to localhost/local domains");
	}
	if (kind === "webhook" && WEBHOOK_HOST_ALLOWLIST.length > 0) {
		const allowed = WEBHOOK_HOST_ALLOWLIST.some(
			(h) => host === h || host.endsWith(`.${h}`),
		);
		if (!allowed)
			throw new Error("Webhook hostname not in WEBHOOK_HOST_ALLOWLIST");
	}
	const records = await lookup(hostname, { all: true, verbatim: true });
	if (records.length === 0) throw new Error("Hostname did not resolve");
	return records.map((rec) => rec.address);
}

export async function resolveValidatedOutboundAddresses(
	hostname: string,
	kind: "webhook" | "proxy" | "probe",
): Promise<string[]> {
	const addresses = await lookupValidatedOutboundAddresses(hostname, kind);
	const publicAddresses = addresses.filter((address) => {
		if (!isPrivateOrLocalIp(address)) return true;
		return DEV_MODE && (kind === "proxy" || kind === "probe");
	});
	if (publicAddresses.length === 0) {
		throw new Error("Hostname resolved only to private/local IPs");
	}
	return [...new Set(publicAddresses)];
}

export async function fetchPinnedUrl(
	url: URL,
	options: {
		method?: string;
		headers?: Record<string, string>;
		body?: string;
		timeoutMs?: number;
		kind: "webhook" | "proxy" | "probe";
		/** Hard cap on response body bytes; aborts the connection when exceeded. */
		maxBytes?: number;
	},
): Promise<Response> {
	const localHost =
		url.hostname === "localhost" ||
		url.hostname.endsWith(".localhost") ||
		url.hostname.endsWith(".local");
	if (
		DEV_MODE &&
		options.kind === "proxy" &&
		(localHost || isPrivateOrLocalIp(url.hostname))
	) {
		const res = await fetch(url.toString(), {
			method: options.method,
			headers: options.headers,
			body: options.body,
		});
		if (options.maxBytes === undefined) return res;
		const body = await readResponseBodyCapped(res, options.maxBytes);
		return new Response(body, {
			status: res.status,
			statusText: res.statusText,
			headers: res.headers,
		});
	}
	const addresses = await resolveValidatedOutboundAddresses(
		url.hostname,
		options.kind,
	);
	const address = addresses[0];
	const isHttps = url.protocol === "https:";
	const requestImpl = isHttps ? httpsRequest : httpRequest;
	const headers: OutgoingHttpHeaders = { ...(options.headers ?? {}) };
	headers.host = url.host;

	return new Promise<Response>((resolve, reject) => {
		const req = requestImpl(
			{
				host: address,
				hostname: address,
				port: url.port ? Number(url.port) : isHttps ? 443 : 80,
				method: options.method ?? "GET",
				path: `${url.pathname}${url.search}`,
				headers,
				servername: isHttps ? url.hostname : undefined,
			},
			(res) => {
				const chunks: Buffer[] = [];
				let total = 0;
				const cap = options.maxBytes;
				let aborted = false;
				res.on("data", (chunk) => {
					if (aborted) return;
					const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
					total += buf.length;
					if (cap !== undefined && total > cap) {
						aborted = true;
						res.destroy();
						reject(new Error("Outbound response exceeded size cap"));
						return;
					}
					chunks.push(buf);
				});
				res.on("end", () => {
					if (aborted) return;
					const body = Buffer.concat(chunks);
					resolve(
						new Response(body, {
							status: res.statusCode ?? 502,
							statusText: res.statusMessage ?? "",
							headers: new Headers(
								Object.entries(res.headers).flatMap(
									([key, value]): [string, string][] => {
										if (value === undefined) return [];
										if (Array.isArray(value))
											return value.map(
												(item) => [key, item] as [string, string],
											);
										return [[key, String(value)]];
									},
								),
							),
						}),
					);
				});
			},
		);

		req.on("error", reject);
		req.setTimeout(options.timeoutMs ?? 10_000, () => {
			req.destroy(new Error("Outbound request timed out"));
		});
		if (options.body !== undefined) req.write(options.body);
		req.end();
	});
}

async function readResponseBodyCapped(
	res: Response,
	maxBytes: number,
): Promise<ArrayBuffer> {
	if (!res.body) return new ArrayBuffer(0);
	const reader = res.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;
			total += value.byteLength;
			if (total > maxBytes) {
				await reader.cancel().catch(() => {});
				throw new Error("Outbound response exceeded size cap");
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}
	const buffer = new ArrayBuffer(total);
	const body = new Uint8Array(buffer);
	let offset = 0;
	for (const chunk of chunks) {
		body.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return buffer;
}

export async function fetchPinnedProbeText(
	rawUrl: string,
	options: {
		method?: string;
		headers?: Record<string, string>;
		body?: string;
		timeoutMs?: number;
		maxBytes: number;
	},
): Promise<{
	status: number;
	headers: Record<string, string>;
	body: string;
	ok: boolean;
}> {
	const safeUrl = await assertSafeProbeTarget(rawUrl);
	const res = await fetchPinnedUrl(safeUrl, {
		kind: "probe",
		method: options.method,
		headers: options.headers,
		body: options.body,
		timeoutMs: options.timeoutMs,
		maxBytes: options.maxBytes,
	});
	const headers: Record<string, string> = {};
	res.headers.forEach((v, k) => {
		headers[k.toLowerCase()] = v;
	});
	return {
		status: res.status,
		headers,
		body: await res.text(),
		ok: res.ok,
	};
}

export async function assertSafeWebhookTarget(rawUrl: string): Promise<URL> {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		throw new Error("Webhook target must be a valid absolute URL");
	}
	if (!["https:", "http:"].includes(parsed.protocol)) {
		throw new Error("Webhook target must use http:// or https://");
	}
	if (!DEV_MODE && parsed.protocol !== "https:") {
		throw new Error("Webhook target must use HTTPS in production");
	}
	if (parsed.username || parsed.password) {
		throw new Error("Webhook target must not include URL credentials");
	}
	await revalidateOutboundHostname(parsed.hostname, "webhook");
	return parsed;
}

export async function assertSafeProxyTarget(rawUrl: string): Promise<URL> {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		throw new Error("targetBaseUrl must be a valid absolute URL");
	}
	if (!["https:", "http:"].includes(parsed.protocol)) {
		throw new Error("targetBaseUrl must use http:// or https://");
	}
	if (!DEV_MODE && parsed.protocol !== "https:") {
		throw new Error("targetBaseUrl must use HTTPS in production");
	}
	if (parsed.username || parsed.password) {
		throw new Error("targetBaseUrl must not include URL credentials");
	}
	await revalidateOutboundHostname(parsed.hostname, "proxy");
	parsed.hash = "";
	return parsed;
}

/**
 * Validate a URL is safe for probe/audit outbound requests.
 * Blocks private/local IPs, localhost, and non-HTTP(S) protocols.
 * Unlike proxy targets, probes are allowed to use HTTP (not just HTTPS)
 * since we're scanning third-party APIs that may not have TLS.
 */
export async function assertSafeProbeTarget(rawUrl: string): Promise<URL> {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		throw new Error("Probe target must be a valid absolute URL");
	}
	if (!["https:", "http:"].includes(parsed.protocol)) {
		throw new Error("Probe target must use http:// or https://");
	}
	if (parsed.username || parsed.password) {
		throw new Error("Probe target must not include URL credentials");
	}
	// Allow localhost in DEV_MODE for local testing
	const localHost =
		parsed.hostname === "localhost" ||
		parsed.hostname.endsWith(".localhost") ||
		parsed.hostname.endsWith(".local");
	if (localHost && !DEV_MODE) {
		throw new Error("Probe target cannot point to localhost in production");
	}
	if (!localHost) {
		await resolveValidatedOutboundAddresses(parsed.hostname, "probe");
	}
	return parsed;
}

/** Re-resolve DNS at forward time to mitigate DNS rebinding between registration and request. */
export async function assertSafeProxyForwardUrl(url: URL): Promise<void> {
	if (!["https:", "http:"].includes(url.protocol))
		throw new Error("Invalid proxy target protocol");
	if (!DEV_MODE && url.protocol !== "https:")
		throw new Error("Proxy target must use HTTPS in production");
	if (url.username || url.password)
		throw new Error("Proxy target must not include URL credentials");
	await revalidateOutboundHostname(url.hostname, "proxy");
}
