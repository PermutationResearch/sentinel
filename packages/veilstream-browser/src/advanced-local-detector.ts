import { deduplicateSpans, RegexPiiDetector } from "./detector.js";
import type { BrowserPiiSpan, LocalPiiDetector } from "./types.js";
import {
	loadWasmNlpPiiDetector,
	type LoadWasmNlpDetectorOptions,
	type WasmNlpPiiDetector,
} from "./wasm-nlp-detector.js";

export interface AdvancedLocalPiiDetectorOptions {
	/**
	 * Compact token classifier for messy semantic spans such as people,
	 * locations, organizations, or other model-declared private entities.
	 */
	semanticDetector: LocalPiiDetector;
	/**
	 * Deterministic structured recognizer lane. Defaults to regex PII detection
	 * for emails, phones, URLs, SSNs, credit cards, account numbers, addresses,
	 * dates, and IP addresses.
	 */
	structuredDetector?: LocalPiiDetector;
	name?: string;
}

export class AdvancedLocalPiiDetector implements LocalPiiDetector {
	readonly name: string;
	private readonly semanticDetector: LocalPiiDetector;
	private readonly structuredDetector: LocalPiiDetector;

	constructor(options: AdvancedLocalPiiDetectorOptions) {
		this.semanticDetector = options.semanticDetector;
		this.structuredDetector = options.structuredDetector ?? new RegexPiiDetector();
		this.name =
			options.name ??
			`advanced-local/${this.semanticDetector.name}+${this.structuredDetector.name}`;
	}

	async detect(text: string): Promise<BrowserPiiSpan[]> {
		const [structuredSpans, semanticSpans] = await Promise.all([
			this.structuredDetector.detect(text),
			this.semanticDetector.detect(text),
		]);
		return deduplicateSpans([...structuredSpans, ...semanticSpans]);
	}
}

export function createAdvancedLocalPiiDetector(
	options: AdvancedLocalPiiDetectorOptions,
): AdvancedLocalPiiDetector {
	return new AdvancedLocalPiiDetector(options);
}

export async function loadAdvancedLocalPiiDetector(
	options: LoadWasmNlpDetectorOptions & {
		structuredDetector?: LocalPiiDetector;
		name?: string;
	},
): Promise<AdvancedLocalPiiDetector> {
	const semanticDetector: WasmNlpPiiDetector = await loadWasmNlpPiiDetector(options);
	return new AdvancedLocalPiiDetector({
		semanticDetector,
		structuredDetector: options.structuredDetector,
		name: options.name,
	});
}
