/**
 * Chooses which documented HTTP endpoint should receive active probe payloads,
 * using path patterns, OpenAPI body field names, and operation summaries/tags.
 */

import type { EndpointInfo } from "./doc-fetcher.js";

const TEXTY_BODY_FIELDS = new Set([
	"content",
	"text",
	"message",
	"messages",
	"prompt",
	"body",
	"query",
	"input",
	"completion",
	"instructions",
	"dialog",
	"utterance",
	"user",
	"role",
]);

/** Pull `POST /v1/foo` style routes out of llms.txt, OpenAPI JSON embedded in HTML, etc. */
export function extractEndpointsFromRawText(text: string): EndpointInfo[] {
	const endpointRe =
		/`?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[^\s`)]+)`?/gi;
	const seen = new Set<string>();
	const out: EndpointInfo[] = [];
	for (const match of text.matchAll(endpointRe)) {
		const method = match[1].toUpperCase();
		const path = match[2];
		const key = `${method} ${path}`;
		if (seen.has(key)) continue;
		seen.add(key);
		out.push({ method, path });
	}
	return out;
}

export function mergeEndpointsFromRawText(
	endpoints: EndpointInfo[],
	rawText: string,
): EndpointInfo[] {
	if (!rawText || rawText.length < 20) return endpoints;
	const extra = extractEndpointsFromRawText(rawText);
	if (extra.length === 0) return endpoints;
	const seen = new Set(endpoints.map((e) => `${e.method} ${e.path}`));
	const merged = [...endpoints];
	for (const e of extra) {
		const k = `${e.method} ${e.path}`;
		if (!seen.has(k)) {
			seen.add(k);
			merged.push(e);
		}
	}
	return merged;
}

function textyBodyFieldScore(ep: EndpointInfo): number {
	const fields = ep.bodyFields?.map((f) => f.toLowerCase()) ?? [];
	let s = 0;
	for (const f of fields) {
		if (
			TEXTY_BODY_FIELDS.has(f) ||
			f.endsWith("_content") ||
			f.endsWith("_text")
		)
			s += 20;
	}
	if (
		fields.some((f) => f === "model" || f === "stream" || f === "temperature")
	)
		s += 8;
	return s;
}

/** Higher score = better candidate for LLM / message injection payloads (POST only). */
function scorePayloadInjectionEndpoint(ep: EndpointInfo): number {
	if (ep.method !== "POST") return -10_000;
	const p = ep.path.toLowerCase();
	const blob = `${ep.summary ?? ""} ${(ep.tags ?? []).join(" ")}`.toLowerCase();
	let s = 0;

	if (/\/(?:v\d+\/)?(?:health|ping|metrics|status|readyz?|live)\b/i.test(p))
		return -10_000;
	if (
		/\/(register|signup|sign-up|login|logout|password|verify|refresh|revoke)\b/i.test(
			p,
		)
	)
		s -= 220;
	if (
		/\/oauth|\/token\b|\/embed|webhook|callback|presign|\/upload|\/download/i.test(
			p,
		)
	)
		s -= 140;

	if (/\/messages\/?$/i.test(p)) s += 140;
	else if (/\/messages\//i.test(p)) s -= 42;
	if (/\/chat\/completions/i.test(p) || /\/completions\/?$/i.test(p)) s += 125;
	if (/\/responses\/?$/i.test(p) || /\/generate\b/i.test(p)) s += 90;
	if (/\/runs\/?$/i.test(p) && /thread/i.test(p)) s += 82;
	if (/message|chat|completion|conversat/i.test(p)) s += 32;
	if (/prompt|infer|assistant|utterance|dialog/i.test(p)) s += 18;
	if (/sync|\/ack|\/read\b|typing|reaction|\/search|\/delete/i.test(p)) s -= 62;

	if (
		/send|create.*message|chat completion|assistant message|user message/i.test(
			blob,
		)
	)
		s += 26;
	if (
		/\blist\b.*\bmessage|get.*message|fetch.*sync|delete.*message/i.test(blob)
	)
		s -= 18;

	s += textyBodyFieldScore(ep);

	const tplCount = (p.match(/\{[^}]+\}/g) ?? []).length;
	s -= tplCount * 6;

	return s;
}

/** Best POST endpoint from parsed docs to receive probe payloads. */
export function pickBestPayloadInjectionEndpoint(
	endpoints: EndpointInfo[],
): EndpointInfo | null {
	const posts = endpoints.filter((e) => e.method === "POST");
	if (posts.length === 0) return null;
	return posts
		.map((ep) => ({ ep, s: scorePayloadInjectionEndpoint(ep) }))
		.sort((a, b) => b.s - a.s)[0].ep;
}

/** Join API server base + OpenAPI-style path without duplicating a trailing /vN segment. */
export function joinApiBaseAndPath(base: string, apiPath: string): string {
	const b = base.replace(/\/$/, "");
	const p = apiPath.startsWith("/") ? apiPath : `/${apiPath}`;
	const ver = b.match(/\/(v\d+)$/i)?.[1];
	if (ver) {
		const prefix = `/${ver}`;
		const pl = p.toLowerCase();
		if (
			pl === prefix ||
			pl.startsWith(`${prefix}/`) ||
			pl.startsWith(`${prefix.toLowerCase()}/`)
		) {
			return b + p.slice(prefix.length);
		}
	}
	return b + p;
}

/**
 * Live POST target for structured message bodies. Docs sites often advertise
 * api.* in text while `docs.baseUrl` still points at the marketing/docs host.
 */
export function resolveStructuredMessageApiBase(
	docsUrl: string,
	docsBaseUrl: string,
	baseOverride?: string,
): string {
	if (baseOverride?.trim()) return baseOverride.replace(/\/$/, "");
	const base = docsBaseUrl.replace(/\/$/, "");
	if (/^https?:\/\/api\./i.test(base)) return base;
	try {
		const { hostname, protocol } = new URL(docsUrl);
		if (hostname.startsWith("docs.")) {
			return `${protocol}//api.${hostname.slice(5)}`.replace(/\/$/, "");
		}
	} catch {
		/* ignore */
	}
	if (base.startsWith("http")) return base;
	try {
		return new URL(docsUrl).origin;
	} catch {
		return base;
	}
}
