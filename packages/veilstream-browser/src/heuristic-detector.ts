import {
	deduplicateSpans,
	RegexPiiDetector,
} from "./detector.js";
import type { BrowserPiiSpan, LocalPiiDetector } from "./types.js";

// Intentionally heuristic: this fallback is not the advanced ONNX/WASM model.
export interface LocalHeuristicDetectorMetadata {
	name: string;
	version: string;
	sizeBytes: number;
	labels: string[];
	description: string;
}

interface Token {
	text: string;
	start: number;
	end: number;
}

interface Candidate {
	startToken: number;
	endToken: number;
	text: string;
	start: number;
	end: number;
}

const MODEL = {
	version: "0.1.0",
	threshold: 0.72,
	intercept: -2.35,
	weights: {
		contextStrong: 1.55,
		contextWeak: 0.55,
		allCapitalized: 1.05,
		hasConnector: 0.28,
		twoTokens: 0.54,
		threeTokens: 0.35,
		hasHonorific: 0.72,
		containsCommonName: 0.7,
		sentenceStartWithoutContext: -0.88,
		containsOrgWord: -1.25,
		containsMonth: -0.85,
		containsStopWord: -1.1,
	},
	commonNames: new Set([
		"aaron",
		"alice",
		"amelia",
		"andres",
		"andrew",
		"anna",
		"ben",
		"bob",
		"camila",
		"carlos",
		"charles",
		"chris",
		"daniel",
		"david",
		"emily",
		"emma",
		"fatima",
		"james",
		"jane",
		"john",
		"jose",
		"liam",
		"marie",
		"maria",
		"michael",
		"nina",
		"noah",
		"olivia",
		"robert",
		"ruiz",
		"sarah",
		"schmidt",
		"sophia",
		"tremblay",
		"william",
	]),
	contextStrong: new Set([
		"name",
		"named",
		"patient",
		"customer",
		"client",
		"applicant",
		"employee",
		"contact",
		"caller",
		"resident",
		"citizen",
		"citoyen",
		"solicitante",
		"bewohner",
		"student",
		"parent",
		"guardian",
		"doctor",
		"nurse",
		"attorney",
		"agent",
		"by",
		"from",
		"signed",
	]),
	contextWeak: new Set([
		"for",
		"with",
		"about",
		"regarding",
		"case",
		"ticket",
		"account",
		"profile",
		"record",
		"message",
		"email",
		"call",
	]),
	honorifics: new Set(["mr", "mrs", "ms", "miss", "dr", "prof"]),
	orgWords: new Set([
		"inc",
		"llc",
		"ltd",
		"corp",
		"corporation",
		"company",
		"university",
		"clinic",
		"center",
		"hospital",
		"office",
		"authority",
		"operations",
		"unit",
		"team",
		"bank",
		"department",
		"ministry",
		"agency",
	]),
	months: new Set([
		"january",
		"february",
		"march",
		"april",
		"may",
		"june",
		"july",
		"august",
		"september",
		"october",
		"november",
		"december",
	]),
	stopWords: new Set([
		"please",
		"urgent",
		"hello",
		"thanks",
		"regards",
		"sentinel",
		"api",
		"admin",
		"export",
		"chat",
		"tools",
	]),
	locationNames: new Set([
		"austin",
		"berlin",
		"bilbao",
		"bonn",
		"boston",
		"calgary",
		"chicago",
		"cologne",
		"dallas",
		"denver",
		"dresden",
		"frankfurt",
		"gatineau",
		"granada",
		"halifax",
		"hamburg",
		"laval",
		"malaga",
		"madrid",
		"montreal",
		"montréal",
		"munich",
		"ottawa",
		"phoenix",
		"portland",
		"quebec",
		"québec",
		"seattle",
		"sevilla",
		"sherbrooke",
		"troisrivieres",
		"trois-rivieres",
		"trois-rivières",
		"toronto",
		"valencia",
		"vancouver",
		"victoria",
		"winnipeg",
		"zaragoza",
	]),
} as const;

export const LOCAL_HEURISTIC_DETECTOR_METADATA: LocalHeuristicDetectorMetadata = {
	name: "veilstream-local-heuristic-detector",
	version: MODEL.version,
	sizeBytes: estimateModelSizeBytes(),
	labels: ["PERSON", "LOCATION", "ORG"],
	description:
		"Embedded browser-local heuristic detector for contextual PERSON, LOCATION, and ORG spans; combines with regex structured PII detection.",
};

export class LocalHeuristicPiiDetector implements LocalPiiDetector {
	readonly name = `local-heuristic/${MODEL.version}`;
	private readonly regex = new RegexPiiDetector();

	detect(text: string): BrowserPiiSpan[] {
		const regexSpans = this.regex.detect(text);
		const tokens = tokenize(text);
		const heuristicSpans = personCandidates(tokens)
			.map((candidate) => ({
				candidate,
				score: scoreCandidate(tokens, candidate),
			}))
			.filter(({ score }) => score >= MODEL.threshold)
			.map(({ candidate }) => ({
				start: candidate.start,
				end: candidate.end,
				label: "PERSON",
			}));

		return deduplicateSpans([
			...regexSpans,
			...heuristicSpans,
			...contextualSpans(tokens),
		]);
	}
}

export function createLocalHeuristicPiiDetector(): LocalPiiDetector {
	return new LocalHeuristicPiiDetector();
}

/**
 * @deprecated Use LocalHeuristicDetectorMetadata.
 */
export type LocalMlModelMetadata = LocalHeuristicDetectorMetadata;

/**
 * @deprecated Use LOCAL_HEURISTIC_DETECTOR_METADATA.
 */
export const LOCAL_ML_MODEL_METADATA = LOCAL_HEURISTIC_DETECTOR_METADATA;

/**
 * @deprecated Use LocalHeuristicPiiDetector.
 */
export class LocalMlPiiDetector extends LocalHeuristicPiiDetector {}

/**
 * @deprecated Use createLocalHeuristicPiiDetector.
 */
export function createLocalMlPiiDetector(): LocalPiiDetector {
	return createLocalHeuristicPiiDetector();
}

function tokenize(text: string): Token[] {
	const tokens: Token[] = [];
	const re = /\b\p{L}[\p{L}'.-]*\b/gu;
	let match = re.exec(text);
	while (match) {
		tokens.push({
			text: match[0],
			start: match.index,
			end: match.index + match[0].length,
		});
		match = re.exec(text);
	}
	return tokens;
}

function personCandidates(tokens: Token[]): Candidate[] {
	const candidates: Candidate[] = [];
	for (let i = 0; i < tokens.length; i++) {
		for (const length of [3, 2]) {
			const group = tokens.slice(i, i + length);
			if (group.length !== length) continue;
			if (!group.every((token) => isCapitalizedNameToken(token.text))) continue;
			candidates.push({
				startToken: i,
				endToken: i + length,
				text: group.map((token) => token.text).join(" "),
				start: group[0].start,
				end: group[group.length - 1].end,
			});
		}
	}
	return candidates;
}

function contextualSpans(tokens: Token[]): BrowserPiiSpan[] {
	const spans: BrowserPiiSpan[] = [];
	for (let index = 0; index < tokens.length; index++) {
		const token = tokens[index];
		const normalized = normalize(token.text);
		if (MODEL.locationNames.has(normalized)) {
			spans.push({ start: token.start, end: token.end, label: "LOCATION" });
		}

		const next = tokens[index + 1];
		if (!next) continue;
		if (
			isCapitalizedNameToken(token.text) &&
			isCapitalizedNameToken(next.text) &&
			MODEL.orgWords.has(normalize(next.text))
		) {
			spans.push({
				start: token.start,
				end: next.end,
				label: "ORG",
			});
			continue;
		}

		if (
			isCapitalizedNameToken(token.text) &&
			isCapitalizedNameToken(next.text) &&
			MODEL.commonNames.has(normalize(token.text)) &&
			MODEL.commonNames.has(normalize(next.text))
		) {
			spans.push({
				start: token.start,
				end: next.end,
				label: "PERSON",
			});
		}
	}
	return spans;
}

function scoreCandidate(tokens: Token[], candidate: Candidate): number {
	const words = candidate.text.split(/\s+/);
	let score = MODEL.intercept;

	if (hasNearbyContext(tokens, candidate, MODEL.contextStrong, 4)) {
		score += MODEL.weights.contextStrong;
	}
	if (hasNearbyContext(tokens, candidate, MODEL.contextWeak, 5)) {
		score += MODEL.weights.contextWeak;
	}
	if (words.every(isCapitalizedNameToken)) score += MODEL.weights.allCapitalized;
	if (words.some((word) => word.includes("-") || word.includes("'"))) {
		score += MODEL.weights.hasConnector;
	}
	if (words.length === 2) score += MODEL.weights.twoTokens;
	if (words.length === 3) score += MODEL.weights.threeTokens;
	if (hasHonorific(tokens, candidate)) score += MODEL.weights.hasHonorific;
	if (words.some((word) => MODEL.commonNames.has(normalize(word)))) {
		score += MODEL.weights.containsCommonName;
	}
	if (candidate.startToken === 0 && !hasNearbyContext(tokens, candidate, MODEL.contextStrong, 4)) {
		score += MODEL.weights.sentenceStartWithoutContext;
	}
	if (words.some((word) => MODEL.orgWords.has(normalize(word)))) {
		score += MODEL.weights.containsOrgWord;
	}
	if (words.some((word) => MODEL.months.has(normalize(word)))) {
		score += MODEL.weights.containsMonth;
	}
	if (words.some((word) => MODEL.stopWords.has(normalize(word)))) {
		score += MODEL.weights.containsStopWord;
	}

	return sigmoid(score);
}

function hasNearbyContext(
	tokens: Token[],
	candidate: Candidate,
	context: ReadonlySet<string>,
	windowSize: number,
): boolean {
	const start = Math.max(0, candidate.startToken - windowSize);
	const end = Math.min(tokens.length, candidate.endToken + windowSize);
	for (let i = start; i < end; i++) {
		if (i >= candidate.startToken && i < candidate.endToken) continue;
		if (context.has(normalize(tokens[i].text))) return true;
	}
	return false;
}

function hasHonorific(tokens: Token[], candidate: Candidate): boolean {
	const previous = tokens[candidate.startToken - 1]?.text;
	return previous ? MODEL.honorifics.has(normalize(previous.replace(/\.$/, ""))) : false;
}

function isCapitalizedNameToken(token: string): boolean {
	return /^\p{Lu}\p{Ll}+(?:['.-]\p{Lu}?\p{Ll}+)?$/u.test(token);
}

function normalize(token: string): string {
	return token
		.toLowerCase()
		.normalize("NFD")
		.replace(/[\u0300-\u036f]/g, "")
		.replace(/[^a-z]/g, "");
}

function sigmoid(value: number): number {
	return 1 / (1 + Math.exp(-value));
}

function estimateModelSizeBytes(): number {
	const serializableModel = {
		version: MODEL.version,
		threshold: MODEL.threshold,
		intercept: MODEL.intercept,
		weights: MODEL.weights,
		commonNames: Array.from(MODEL.commonNames),
		contextStrong: Array.from(MODEL.contextStrong),
		contextWeak: Array.from(MODEL.contextWeak),
		honorifics: Array.from(MODEL.honorifics),
		orgWords: Array.from(MODEL.orgWords),
		months: Array.from(MODEL.months),
		stopWords: Array.from(MODEL.stopWords),
	};
	return new TextEncoder().encode(JSON.stringify(serializableModel)).byteLength;
}
