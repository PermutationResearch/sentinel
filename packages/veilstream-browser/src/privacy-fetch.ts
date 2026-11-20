import type {
	PrivacyFetchInit,
	PrivacyFetchResult,
	PrivacyReceipt,
	PrivacyRouteDetectorRequirement,
	PrivacyRoutePolicy,
	PrivacyRoutePolicyReceipt,
	SanitizeOptions,
	VeilStreamBrowser,
} from "./types.js";

type Sanitizer = Pick<VeilStreamBrowser, "sanitize">;

interface SanitizedBody {
	body: BodyInit | null | undefined;
	receipt: PrivacyReceipt;
}

interface MatchedRoutePolicy {
	route: string;
	policy?: PrivacyRoutePolicy;
}

export function createPrivacyFetch(
	veil: Sanitizer,
	defaults: PrivacyFetchInit = {},
) {
	return (
		input: RequestInfo | URL,
		init: PrivacyFetchInit = {},
	): Promise<PrivacyFetchResult> =>
		privacyFetch(veil, input, mergeFetchInit(defaults, init));
}

export async function privacyFetch(
	veil: Sanitizer,
	input: RequestInfo | URL,
	init: PrivacyFetchInit = {},
): Promise<PrivacyFetchResult> {
	const fetchImpl = init.fetchImpl ?? globalThis.fetch;
	if (!fetchImpl) throw new Error("fetch is required for VeilStream protected send");

	const headers = new Headers(init.headers ?? requestHeaders(input));
	const method = init.method ?? requestMethod(input);
	const matchedPolicy = resolveRoutePolicy(input, init);
	const effectiveMode = matchedPolicy.policy?.mode ?? init.mode;
	const sanitizeOptions: SanitizeOptions = effectiveMode ? { mode: effectiveMode } : {};
	const allowUnsupportedBody =
		matchedPolicy.policy?.allowUnsupportedBody ?? init.allowUnsupportedBody;
	const body = await resolveBody(input, init, headers);
	const sanitized = await sanitizeBody(veil, body, sanitizeOptions, allowUnsupportedBody);
	const receipt = withRoutePolicyReceipt(sanitized.receipt, matchedPolicy);

	enforceDetectorRequirement(receipt.detector, matchedPolicy.policy);

	headers.set("x-sentinel-privacy-mode", receipt.privacyMode);
	headers.set("x-sentinel-pii-removed", String(receipt.piiRemoved));
	headers.set("x-sentinel-privacy-detector", receipt.detector);
	headers.set("x-sentinel-privacy-categories", receipt.categories.join(","));
	if (receipt.routePolicy?.matched) {
		headers.set("x-sentinel-privacy-route", receipt.routePolicy.route);
		headers.set("x-sentinel-privacy-route-policy", receipt.routePolicy.id ?? "matched");
		if (receipt.routePolicy.requiredDetector) {
			headers.set(
				"x-sentinel-privacy-required-detector",
				receipt.routePolicy.requiredDetector,
			);
		}
	}

	init.onReceipt?.(receipt);

	const requestInit: RequestInit = {
		...toRequestInit(init),
		method,
		headers,
		body: sanitized.body,
	};
	const response = await fetchImpl(input, requestInit);
	return {
		response,
		receipt,
		...(isInspectableBody(sanitized.body) ? { sanitizedBody: sanitized.body } : {}),
	};
}

async function sanitizeBody(
	veil: Sanitizer,
	body: BodyInit | null | undefined,
	options: SanitizeOptions,
	allowUnsupportedBody: boolean | undefined,
): Promise<SanitizedBody> {
	if (body === null || body === undefined) {
		const result = await veil.sanitize("", options);
		return { body, receipt: result.receipt };
	}

	if (typeof body === "string") {
		const result = await veil.sanitize(body, options);
		return { body: result.text, receipt: result.receipt };
	}

	if (body instanceof URLSearchParams) {
		const sanitized = new URLSearchParams();
		const receipts: PrivacyReceipt[] = [];
		for (const [key, value] of body.entries()) {
			const result = await veil.sanitize(value, options);
			sanitized.append(key, result.text);
			receipts.push(result.receipt);
		}
		return { body: sanitized, receipt: mergeReceipts(receipts) };
	}

	if (typeof FormData !== "undefined" && body instanceof FormData) {
		const sanitized = new FormData();
		const receipts: PrivacyReceipt[] = [];
		for (const [key, value] of body.entries()) {
			if (typeof value !== "string") {
				if (!allowUnsupportedBody) {
					throw new Error("VeilStream refused to send unsupported FormData file/blob body");
				}
				sanitized.append(key, value);
				continue;
			}
			const result = await veil.sanitize(value, options);
			sanitized.append(key, result.text);
			receipts.push(result.receipt);
		}
		return { body: sanitized, receipt: mergeReceipts(receipts) };
	}

	if (allowUnsupportedBody) {
		const result = await veil.sanitize("", options);
		return { body, receipt: result.receipt };
	}

	throw new Error("VeilStream refused to send an unsupported body type");
}

async function resolveBody(
	input: RequestInfo | URL,
	init: PrivacyFetchInit,
	headers: Headers,
): Promise<BodyInit | null | undefined> {
	if (init.json !== undefined) {
		if (!headers.has("content-type")) headers.set("content-type", "application/json");
		return JSON.stringify(init.json);
	}
	if ("body" in init) return init.body;
	if (typeof Request !== "undefined" && input instanceof Request && input.body) {
		return await input.clone().text();
	}
	return undefined;
}

function requestHeaders(input: RequestInfo | URL): HeadersInit | undefined {
	return typeof Request !== "undefined" && input instanceof Request
		? input.headers
		: undefined;
}

function requestMethod(input: RequestInfo | URL): string | undefined {
	return typeof Request !== "undefined" && input instanceof Request
		? input.method
		: undefined;
}

function mergeFetchInit(
	defaults: PrivacyFetchInit,
	init: PrivacyFetchInit,
): PrivacyFetchInit {
	return {
		...defaults,
		...init,
		headers: new Headers([
			...new Headers(defaults.headers).entries(),
			...new Headers(init.headers).entries(),
		]),
		routePolicies: init.routePolicies ?? defaults.routePolicies,
	};
}

function isInspectableBody(
	body: BodyInit | null | undefined,
): body is string | URLSearchParams | FormData {
	return (
		typeof body === "string" ||
		body instanceof URLSearchParams ||
		(typeof FormData !== "undefined" && body instanceof FormData)
	);
}

function toRequestInit(init: PrivacyFetchInit): RequestInit {
	return {
		cache: init.cache,
		credentials: init.credentials,
		integrity: init.integrity,
		keepalive: init.keepalive,
		method: init.method,
		redirect: init.redirect,
		referrer: init.referrer,
		referrerPolicy: init.referrerPolicy,
		signal: init.signal,
		window: init.window,
	};
}

function mergeReceipts(receipts: PrivacyReceipt[]): PrivacyReceipt {
	if (receipts.length === 0) {
		return {
			privacyMode: "browser-local",
			detector: "none",
			mode: "redact",
			worker: false,
			piiRemoved: false,
			categories: [],
			spansCount: 0,
			sentRawTextToServer: false,
			vault: "none",
			createdAt: new Date().toISOString(),
		};
	}
	const [first] = receipts;
	const categories = Array.from(new Set(receipts.flatMap((receipt) => receipt.categories))).sort();
	const detectors = Array.from(new Set(receipts.map((receipt) => receipt.detector)));
	return {
		...first,
		detector: detectors.length === 1 ? detectors[0] : `mixed(${detectors.join(",")})`,
		piiRemoved: receipts.some((receipt) => receipt.piiRemoved),
		categories,
		spansCount: receipts.reduce((sum, receipt) => sum + receipt.spansCount, 0),
	};
}

function resolveRoutePolicy(
	input: RequestInfo | URL,
	init: PrivacyFetchInit,
): MatchedRoutePolicy {
	const route = init.route ?? requestPath(input);
	const policy = init.routePolicies?.find((item) => routeMatches(item.match, route));
	return { route, policy };
}

function requestPath(input: RequestInfo | URL): string {
	const raw =
		typeof Request !== "undefined" && input instanceof Request
			? input.url
			: String(input);
	try {
		const base =
			typeof globalThis.location !== "undefined"
				? globalThis.location.href
				: "https://sentinel.local";
		return new URL(raw, base).pathname;
	} catch {
		return raw.startsWith("/") ? raw : `/${raw}`;
	}
}

function routeMatches(match: string | RegExp, route: string): boolean {
	if (match instanceof RegExp) return match.test(route);
	if (!match.includes("*")) return route === match;
	const escaped = match
		.split("*")
		.map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
		.join(".*");
	return new RegExp(`^${escaped}$`).test(route);
}

function withRoutePolicyReceipt(
	receipt: PrivacyReceipt,
	matched: MatchedRoutePolicy,
): PrivacyReceipt {
	const routePolicy: PrivacyRoutePolicyReceipt = matched.policy
		? {
				matched: true,
				id: matched.policy.id,
				route: matched.route,
				mode: matched.policy.mode,
				requiredDetector: matched.policy.requiredDetector,
			}
		: {
				matched: false,
				route: matched.route,
			};
	return {
		...receipt,
		routePolicy,
	};
}

function enforceDetectorRequirement(
	detector: string,
	policy: PrivacyRoutePolicy | undefined,
): void {
	if (!policy?.requiredDetector) return;
	if (satisfiesDetectorRequirement(detector, policy.requiredDetector)) return;
	throw new Error(
		`VeilStream route policy ${policy.id ?? policy.match.toString()} requires ${policy.requiredDetector} detector, got ${detector}`,
	);
}

function satisfiesDetectorRequirement(
	detector: string,
	required: PrivacyRouteDetectorRequirement,
): boolean {
	if (required === "regex") return true;
	if (required === "local-heuristic") {
		return detector.startsWith("local-heuristic/") || isAdvancedLocalDetector(detector);
	}
	return isAdvancedLocalDetector(detector);
}

function isAdvancedLocalDetector(detector: string): boolean {
	return (
		detector !== "regex" &&
		!detector.startsWith("local-heuristic/") &&
		!detector.startsWith("local-ml/")
	);
}
