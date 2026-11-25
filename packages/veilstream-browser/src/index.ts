import { sanitizeLocally } from "./core.js";
import { privacyFetch } from "./privacy-fetch.js";
import type {
	BuiltInDetectorPreset,
	LocalVaultKind,
	PrivacyFetchInit,
	PrivacyFetchResult,
	SanitizeOptions,
	SanitizeResult,
	VeilStreamBrowser,
	VeilStreamBrowserOptions,
	VeilStreamMode,
	WorkerRequest,
	WorkerResponse,
} from "./types.js";
import { createVault, type LocalVault } from "./vault.js";

export type {
	BrowserPiiSpan,
	BuiltInDetectorPreset,
	LocalPiiDetector,
	LocalVaultKind,
	PiiCategory,
	PrivacyReceipt,
	PrivacyFetchInit,
	PrivacyFetchResult,
	PrivacyRouteDetectorRequirement,
	PrivacyRoutePolicy,
	PrivacyRoutePolicyReceipt,
	ReplacementSpan,
	SanitizeOptions,
	SanitizeResult,
	VeilStreamBrowser,
	VeilStreamBrowserOptions,
	VeilStreamMode,
} from "./types.js";
export { createPrivacyFetch, privacyFetch } from "./privacy-fetch.js";
export { RegexPiiDetector } from "./detector.js";
export {
	createKnownTermsPiiDetector,
	type KnownTerm,
	type KnownTermsDetectorOptions,
	KnownTermsPiiDetector,
} from "./known-terms-detector.js";
export {
	createLocalHeuristicPiiDetector,
	createLocalMlPiiDetector,
	LocalHeuristicPiiDetector,
	LocalMlPiiDetector,
	LOCAL_HEURISTIC_DETECTOR_METADATA,
	LOCAL_ML_MODEL_METADATA,
	type LocalHeuristicDetectorMetadata,
	type LocalMlModelMetadata,
} from "./heuristic-detector.js";
export {
	createWasmNlpPiiDetector,
	DEFAULT_WASM_NLP_MAX_BYTES,
	loadWasmNlpPiiDetector,
	validateWasmNlpManifest,
	WasmNlpPiiDetector,
	type LoadWasmNlpDetectorOptions,
	type WasmNlpDetectorOptions,
	type WasmNlpModelManifest,
	type WasmNlpRuntime,
	type WasmNlpRuntimeModule,
} from "./wasm-nlp-detector.js";
export {
	AdvancedLocalPiiDetector,
	createAdvancedLocalPiiDetector,
	loadAdvancedLocalPiiDetector,
	type AdvancedLocalPiiDetectorOptions,
} from "./advanced-local-detector.js";

export async function createVeilStreamBrowser(
	options: VeilStreamBrowserOptions = {},
): Promise<VeilStreamBrowser> {
	const mode = options.mode ?? "redact";
	const localVault = options.localVault ?? "memory";
	const shouldUseWorker = options.worker ?? canUseWorker();

	if (shouldUseWorker && !options.detector && localVault !== "sessionStorage") {
		const worker = createWorker(options.workerUrl);
		if (worker) {
			return new WorkerVeilStream(
				worker,
				mode,
				localVault,
				options.detectorPreset ?? "regex",
			);
		}
	}

	return new InlineVeilStream(mode, localVault, options);
}

export function renderPrivacyReceipt(
	receipt: SanitizeResult["receipt"],
): string {
	if (!receipt.piiRemoved) return "No PII detected before send";
	const categories = receipt.categories.join(", ");
	return `PII removed before send: ${receipt.spansCount} span${receipt.spansCount === 1 ? "" : "s"} (${categories})`;
}

class InlineVeilStream implements VeilStreamBrowser {
	private vault: LocalVault | null = null;

	constructor(
		private readonly defaultMode: VeilStreamMode,
		private readonly localVault: Exclude<LocalVaultKind, "none">,
		private readonly options: VeilStreamBrowserOptions,
	) {}

	async sanitize(
		text: string,
		options: SanitizeOptions = {},
	): Promise<SanitizeResult> {
		return sanitizeLocally(text, {
			mode: options.mode ?? this.defaultMode,
			localVault: this.localVault,
			worker: false,
			detectorPreset: this.options.detectorPreset,
			detector: this.options.detector,
			vault: this.vaultFor(options.mode ?? this.defaultMode),
		});
	}

	fetch(
		input: RequestInfo | URL,
		init: PrivacyFetchInit = {},
	): Promise<PrivacyFetchResult> {
		return privacyFetch(this, input, init);
	}

	destroy(): void {}

	private vaultFor(mode: VeilStreamMode): LocalVault {
		if (mode === "redact") return createVault("none");
		this.vault ??= createVault(this.localVault);
		return this.vault;
	}
}

class WorkerVeilStream implements VeilStreamBrowser {
	private nextId = 1;
	private readonly pending = new Map<
		number,
		{
			resolve: (result: SanitizeResult) => void;
			reject: (error: Error) => void;
		}
	>();

	constructor(
		private readonly worker: Worker,
		private readonly defaultMode: VeilStreamMode,
		private readonly localVault: Exclude<LocalVaultKind, "none">,
		private readonly detectorPreset: BuiltInDetectorPreset,
	) {
		this.worker.addEventListener("message", this.handleMessage);
		this.worker.addEventListener("error", this.handleError);
	}

	sanitize(
		text: string,
		options: SanitizeOptions = {},
	): Promise<SanitizeResult> {
		const id = this.nextId++;
		const message: WorkerRequest = {
			type: "sanitize",
			id,
			text,
			mode: options.mode ?? this.defaultMode,
			localVault: this.localVault,
			detectorPreset: this.detectorPreset,
		};

		return new Promise((resolve, reject) => {
			this.pending.set(id, { resolve, reject });
			this.worker.postMessage(message);
		});
	}

	fetch(
		input: RequestInfo | URL,
		init: PrivacyFetchInit = {},
	): Promise<PrivacyFetchResult> {
		return privacyFetch(this, input, init);
	}

	destroy(): void {
		this.worker.removeEventListener("message", this.handleMessage);
		this.worker.removeEventListener("error", this.handleError);
		for (const pending of this.pending.values()) {
			pending.reject(new Error("VeilStream worker was destroyed"));
		}
		this.pending.clear();
		this.worker.terminate();
	}

	private readonly handleMessage = (
		event: MessageEvent<WorkerResponse>,
	): void => {
		const message = event.data;
		if (message.type === "reset") return;

		const pending = this.pending.get(message.id);
		if (!pending) return;
		this.pending.delete(message.id);

		if (message.type === "error") {
			pending.reject(new Error(message.error));
			return;
		}

		pending.resolve(message.result);
	};

	private readonly handleError = (event: ErrorEvent): void => {
		for (const pending of this.pending.values()) {
			pending.reject(new Error(event.message || "VeilStream worker failed"));
		}
		this.pending.clear();
	};
}

function canUseWorker(): boolean {
	return typeof Worker !== "undefined";
}

function createWorker(workerUrl?: string | URL): Worker | null {
	try {
		const url = workerUrl ?? new URL("./worker.js", import.meta.url);
		return new Worker(url, { type: "module", name: "sentinel-veilstream" });
	} catch {
		return null;
	}
}
