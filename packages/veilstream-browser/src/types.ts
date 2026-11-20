export type VeilStreamMode = "redact" | "pseudonymize";

export type LocalVaultKind = "none" | "memory" | "sessionStorage";

export type PiiCategory =
	| "EMAIL"
	| "URL"
	| "PHONE"
	| "CREDIT_CARD"
	| "SSN"
	| "ACCOUNT_NUMBER"
	| "ADDRESS"
	| "DATE"
	| "IP_ADDRESS"
	| "PERSON"
	| "LOCATION"
	| "ORG"
	| string;

export interface BrowserPiiSpan {
	start: number;
	end: number;
	label: PiiCategory;
	confidence?: number;
}

export interface ReplacementSpan extends BrowserPiiSpan {
	replacement: string;
}

export interface LocalPiiDetector {
	readonly name: string;
	detect(text: string): BrowserPiiSpan[] | Promise<BrowserPiiSpan[]>;
}

export type BuiltInDetectorPreset = "regex" | "local-heuristic" | "local-ml";

export type PrivacyRouteDetectorRequirement =
	| "regex"
	| "local-heuristic"
	| "advanced-local";

export interface PrivacyRoutePolicy {
	id?: string;
	match: string | RegExp;
	mode?: VeilStreamMode;
	requiredDetector?: PrivacyRouteDetectorRequirement;
	allowUnsupportedBody?: boolean;
}

export interface PrivacyRoutePolicyReceipt {
	matched: boolean;
	id?: string;
	route: string;
	mode?: VeilStreamMode;
	requiredDetector?: PrivacyRouteDetectorRequirement;
}

export interface PrivacyReceipt {
	privacyMode: "browser-local";
	detector: string;
	mode: VeilStreamMode;
	worker: boolean;
	piiRemoved: boolean;
	categories: PiiCategory[];
	spansCount: number;
	sentRawTextToServer: false;
	vault: LocalVaultKind;
	createdAt: string;
	routePolicy?: PrivacyRoutePolicyReceipt;
}

export interface SanitizeResult {
	text: string;
	receipt: PrivacyReceipt;
	spans: ReplacementSpan[];
}

export interface SanitizeOptions {
	mode?: VeilStreamMode;
}

export interface PrivacyFetchInit extends Omit<RequestInit, "body" | "mode"> {
	body?: BodyInit | null;
	/**
	 * Convenience JSON body. The SDK stringifies and sanitizes this locally.
	 */
	json?: unknown;
	/**
	 * Override the SDK default redaction/pseudonymization mode for this request.
	 */
	mode?: VeilStreamMode;
	/**
	 * Route used for route-aware privacy policy. Defaults to the request URL path.
	 */
	route?: string;
	/**
	 * Optional per-route controls for protected send. Useful for requiring
	 * pseudonymization or an advanced local ONNX/WASM detector on sensitive paths.
	 */
	routePolicies?: PrivacyRoutePolicy[];
	/**
	 * Called before the sanitized request is sent. Safe for UI display because
	 * receipts never contain raw PII.
	 */
	onReceipt?: (receipt: PrivacyReceipt) => void;
	/**
	 * Inject fetch in tests or non-browser runtimes. Defaults to global fetch.
	 */
	fetchImpl?: typeof fetch;
	/**
	 * Fail-closed by default for binary/streaming bodies that cannot be inspected.
	 */
	allowUnsupportedBody?: boolean;
}

export interface PrivacyFetchResult {
	response: Response;
	receipt: PrivacyReceipt;
	sanitizedBody?: string | URLSearchParams | FormData;
}

export interface VeilStreamBrowserOptions {
	/**
	 * Default behavior when a span is found. Redaction is irreversible;
	 * pseudonymization uses a browser-local vault and never syncs raw PII.
	 */
	mode?: VeilStreamMode;
	/**
	 * Run detection inside a Web Worker when the environment supports it.
	 * Defaults to true in browsers.
	 */
	worker?: boolean;
	/**
	 * Optional worker URL for bundlers/CDNs. When omitted, the SDK attempts
	 * new Worker(new URL("./worker.js", import.meta.url), { type: "module" }).
	 */
	workerUrl?: string | URL;
	/**
	 * Built-in local detector. "regex" is the safest small default.
	 * "local-heuristic" adds deterministic browser-local context heuristics.
	 * "local-ml" is a deprecated alias for "local-heuristic".
	 * Advanced local ONNX/WASM models should be passed through detector.
	 */
	detectorPreset?: BuiltInDetectorPreset;
	/**
	 * Browser-local vault for reversible pseudonyms. Redaction uses "none".
	 * sessionStorage persists only in the current browser tab session.
	 */
	localVault?: Exclude<LocalVaultKind, "none">;
	/**
	 * Extension point for advanced local-only ONNX/WASM/NLP detectors. The SDK
	 * will not fetch or call remote model services by default.
	 */
	detector?: LocalPiiDetector;
}

export interface VeilStreamBrowser {
	sanitize(text: string, options?: SanitizeOptions): Promise<SanitizeResult>;
	fetch(
		input: RequestInfo | URL,
		init?: PrivacyFetchInit,
	): Promise<PrivacyFetchResult>;
	destroy(): void;
}

export type WorkerRequest =
	| {
			type: "sanitize";
			id: number;
			text: string;
			mode: VeilStreamMode;
			localVault: LocalVaultKind;
			detectorPreset: BuiltInDetectorPreset;
	  }
	| {
			type: "resetVault";
			id: number;
	  };

export type WorkerResponse =
	| {
			type: "result";
			id: number;
			result: SanitizeResult;
	  }
	| {
			type: "reset";
			id: number;
	  }
	| {
			type: "error";
			id: number;
			error: string;
	  };
