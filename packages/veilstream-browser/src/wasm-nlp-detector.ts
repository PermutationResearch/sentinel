import { deduplicateSpans } from "./detector.js";
import type { BrowserPiiSpan, LocalPiiDetector, PiiCategory } from "./types.js";

export interface WasmNlpModelManifest {
	format: "sentinel.veilstream.wasm-nlp.v1";
	name: string;
	version: string;
	sizeBytes: number;
	sha256?: string;
	labels: PiiCategory[];
	language: string;
	labelNormalization?: string;
	syntheticDiversity?: string;
	runtime: {
		adapterUrl: string;
		ortJsUrl?: string;
		wasmUrl?: string;
		modelUrl: string;
		tokenizerUrl?: string;
		vocabUrl?: string;
		labelsUrl?: string;
	};
	thresholds?: Partial<Record<PiiCategory, number>>;
	/**
	 * Lowers the "outside" (not personal data) logit by this much before each word's label is
	 * chosen, so borderline words are redacted: more recall for more redaction. 0 (default) is
	 * plain argmax.
	 */
	outsideLogitBias?: number;
	tokenizer?: {
		lowercase?: boolean;
		maxLength?: number;
		/** Word pieces shared by neighbouring windows when text is longer than maxLength (default 32). */
		windowOverlap?: number;
	};
	description?: string;
}

export interface WasmNlpRuntime {
	name: string;
	detect(text: string, manifest: WasmNlpModelManifest): Promise<BrowserPiiSpan[]>;
	destroy?(): void;
}

export interface WasmNlpDetectorOptions {
	manifest: WasmNlpModelManifest;
	runtime: WasmNlpRuntime;
	maxModelBytes?: number;
}

export interface LoadWasmNlpDetectorOptions {
	manifestUrl: string | URL;
	fetchImpl?: typeof fetch;
	importAdapter?: (adapterUrl: string) => Promise<WasmNlpRuntimeModule>;
	maxModelBytes?: number;
}

export interface WasmNlpRuntimeModule {
	createDetector(manifest: WasmNlpModelManifest): Promise<WasmNlpRuntime>;
}

export const DEFAULT_WASM_NLP_MAX_BYTES = 16 * 1024 * 1024;

const SEMANTIC_MODEL_LABELS = new Set(["PERSON", "LOCATION", "ORG"]);
const SEMANTIC_GENERIC_SPANS = new Set([
	"a",
	"administration",
	"agency",
	"an",
	"and",
	"application",
	"as",
	"at",
	"authority",
	"bank",
	"board",
	"branch",
	"building",
	"bureau",
	"case",
	"centre",
	"city",
	"clinic",
	"committee",
	"company",
	"council",
	"county",
	"court",
	"department",
	"division",
	"district",
	"dr",
	"faculty",
	"for",
	"foundation",
	"from",
	"government",
	"group",
	"hospital",
	"in",
	"institute",
	"minister",
	"ministry",
	"mr",
	"mrs",
	"ms",
	"of",
	"office",
	"on",
	"or",
	"organization",
	"patient",
	"prof",
	"program",
	"province",
	"school",
	"service",
	"services",
	"state",
	"team",
	"the",
	"to",
	"trust",
	"university",
	"with",
	"without",
]);

export class WasmNlpPiiDetector implements LocalPiiDetector {
	readonly name: string;

	constructor(
		private readonly manifest: WasmNlpModelManifest,
		private readonly runtime: WasmNlpRuntime,
		maxModelBytes = DEFAULT_WASM_NLP_MAX_BYTES,
	) {
		validateWasmNlpManifest(manifest, maxModelBytes);
		this.name = `${runtime.name}/${manifest.name}@${manifest.version}`;
	}

	async detect(text: string): Promise<BrowserPiiSpan[]> {
		const spans = await this.runtime.detect(text, this.manifest);
			return deduplicateSpans(
				spans
					.filter((span) => isValidSpan(text, span))
					.filter((span) => isMeaningfulSemanticSpan(text, span))
					.filter((span) => meetsManifestThreshold(span, this.manifest))
					.map((span) => ({ ...span, label: span.label.toUpperCase() })),
			);
	}

	destroy(): void {
		this.runtime.destroy?.();
	}
}

export function createWasmNlpPiiDetector(
	options: WasmNlpDetectorOptions,
): WasmNlpPiiDetector {
	return new WasmNlpPiiDetector(
		options.manifest,
		options.runtime,
		options.maxModelBytes,
	);
}

export async function loadWasmNlpPiiDetector(
	options: LoadWasmNlpDetectorOptions,
): Promise<WasmNlpPiiDetector> {
	const fetcher = options.fetchImpl ?? globalThis.fetch;
	if (!fetcher) throw new Error("fetch is required to load a WASM/NLP model");

	const manifest = await fetchManifest(fetcher, options.manifestUrl);
	validateWasmNlpManifest(manifest, options.maxModelBytes);

	const runtimeModule = options.importAdapter
		? await options.importAdapter(manifest.runtime.adapterUrl)
		: await import(/* @vite-ignore */ manifest.runtime.adapterUrl) as WasmNlpRuntimeModule;
	const runtime = await runtimeModule.createDetector(manifest);

	return new WasmNlpPiiDetector(manifest, runtime, options.maxModelBytes);
}

export function validateWasmNlpManifest(
	manifest: WasmNlpModelManifest,
	maxModelBytes = DEFAULT_WASM_NLP_MAX_BYTES,
): void {
	if (manifest.format !== "sentinel.veilstream.wasm-nlp.v1") {
		throw new Error("Unsupported VeilStream WASM/NLP manifest format");
	}
	if (!manifest.name.trim()) throw new Error("Model manifest name is required");
	if (!manifest.version.trim()) throw new Error("Model manifest version is required");
	if (!Number.isFinite(manifest.sizeBytes) || manifest.sizeBytes <= 0) {
		throw new Error("Model manifest sizeBytes must be positive");
	}
	if (manifest.sizeBytes > maxModelBytes) {
		throw new Error(
			`Model is too large: ${manifest.sizeBytes} bytes exceeds ${maxModelBytes} bytes`,
		);
	}
	if (manifest.labels.length === 0) {
		throw new Error("Model manifest must declare at least one label");
	}
	if (
		manifest.outsideLogitBias !== undefined &&
		(typeof manifest.outsideLogitBias !== "number" ||
			!Number.isFinite(manifest.outsideLogitBias) ||
			manifest.outsideLogitBias < 0 ||
			manifest.outsideLogitBias > 10)
	) {
		throw new Error("Model manifest outsideLogitBias must be between 0 and 10");
	}
	if (manifest.thresholds) {
		for (const [label, threshold] of Object.entries(manifest.thresholds)) {
			if (!manifest.labels.map((item) => item.toUpperCase()).includes(label.toUpperCase())) {
				throw new Error(`Model manifest threshold label ${label} is not declared`);
			}
			if (
				typeof threshold !== "number" ||
				!Number.isFinite(threshold) ||
				threshold < 0 ||
				threshold > 1
			) {
				throw new Error(`Model manifest threshold for ${label} must be between 0 and 1`);
			}
		}
	}
	if (!manifest.runtime.adapterUrl || !manifest.runtime.modelUrl) {
		throw new Error("Model manifest runtime adapterUrl and modelUrl are required");
	}
}

async function fetchManifest(
	fetcher: typeof fetch,
	manifestUrl: string | URL,
): Promise<WasmNlpModelManifest> {
	const response = await fetcher(manifestUrl);
	if (!response.ok) {
		throw new Error(`Failed to load VeilStream model manifest: ${response.status}`);
	}
	return await response.json() as WasmNlpModelManifest;
}

function isValidSpan(text: string, span: BrowserPiiSpan): boolean {
	return (
		Number.isInteger(span.start) &&
		Number.isInteger(span.end) &&
		span.start >= 0 &&
		span.end > span.start &&
		span.end <= text.length &&
		typeof span.label === "string" &&
		span.label.length > 0 &&
		(span.confidence === undefined ||
			(Number.isFinite(span.confidence) && span.confidence >= 0 && span.confidence <= 1))
	);
}

function isMeaningfulSemanticSpan(text: string, span: BrowserPiiSpan): boolean {
	const label = span.label.toUpperCase();
	if (!SEMANTIC_MODEL_LABELS.has(label)) return true;

	const surface = text.slice(span.start, span.end).trim();
	if (!surface) return false;
	if (!hasLetterOrNumber(surface)) return false;

	const normalized = surface.replace(/\s+/g, " ").toLocaleLowerCase("en-US");
	return !SEMANTIC_GENERIC_SPANS.has(normalized);
}

function hasLetterOrNumber(value: string): boolean {
	for (const char of value) {
		if (/\p{L}|\p{N}/u.test(char)) return true;
	}
	return false;
}

function meetsManifestThreshold(
	span: BrowserPiiSpan,
	manifest: WasmNlpModelManifest,
): boolean {
	if (span.confidence === undefined) return true;
	const threshold = manifest.thresholds?.[span.label.toUpperCase()];
	return threshold === undefined || span.confidence >= threshold;
}
