import { RegexPiiDetector } from "./detector.js";
import { LocalHeuristicPiiDetector } from "./heuristic-detector.js";
import type {
	BuiltInDetectorPreset,
	LocalPiiDetector,
	LocalVaultKind,
	PiiCategory,
	PrivacyReceipt,
	SanitizeResult,
	VeilStreamMode,
} from "./types.js";
import { applyReplacements, createVault, type LocalVault } from "./vault.js";

export interface SanitizeCoreOptions {
	mode: VeilStreamMode;
	localVault: LocalVaultKind;
	worker: boolean;
	detectorPreset?: BuiltInDetectorPreset;
	detector?: LocalPiiDetector;
	vault?: LocalVault;
}

export async function sanitizeLocally(
	text: string,
	options: SanitizeCoreOptions,
): Promise<SanitizeResult> {
	const detector = options.detector ?? builtInDetector(options.detectorPreset);
	const spans = await detector.detect(text);
	const vaultKind = options.mode === "pseudonymize" ? options.localVault : "none";
	const vault =
		vaultKind === "none"
			? createVault("none")
			: options.vault ?? createVault(vaultKind);
	const { text: sanitizedText, spans: replacementSpans } = applyReplacements(
		text,
		spans,
		vault,
	);
	const categories = unique(replacementSpans.map((span) => span.label)).sort();

	return {
		text: sanitizedText,
		spans: replacementSpans,
		receipt: buildReceipt({
			detector: detector.name,
			mode: options.mode,
			worker: options.worker,
			vault: vaultKind,
			spansCount: replacementSpans.length,
			categories,
		}),
	};
}

function buildReceipt(input: {
	detector: string;
	mode: VeilStreamMode;
	worker: boolean;
	vault: LocalVaultKind;
	spansCount: number;
	categories: PiiCategory[];
}): PrivacyReceipt {
	return {
		privacyMode: "browser-local",
		detector: input.detector,
		mode: input.mode,
		worker: input.worker,
		piiRemoved: input.spansCount > 0,
		categories: input.categories,
		spansCount: input.spansCount,
		sentRawTextToServer: false,
		vault: input.vault,
		createdAt: new Date().toISOString(),
	};
}

function unique<T>(items: T[]): T[] {
	return Array.from(new Set(items));
}

function builtInDetector(preset: BuiltInDetectorPreset = "regex"): LocalPiiDetector {
	return preset === "regex"
		? new RegexPiiDetector()
		: new LocalHeuristicPiiDetector();
}
