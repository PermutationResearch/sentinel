import type { BrowserPiiSpan, LocalPiiDetector, PiiCategory } from "./types.js";

/** A name the caller already knows is private: a client, contact, building or company. */
export interface KnownTerm {
	text: string;
	label: PiiCategory;
}

export interface KnownTermsDetectorOptions {
	/** Terms shorter than this are skipped; very short names match too much ordinary text. Default 3. */
	minLength?: number;
}

/**
 * Exact-match lane for names the caller supplies (a CRM's clients and contacts, a property
 * list). Matching ignores case and treats any run of whitespace as one space; a term matches
 * only as whole words, and the longest term wins where terms overlap.
 */
export class KnownTermsPiiDetector implements LocalPiiDetector {
	readonly name = "known-terms";
	private readonly pattern: RegExp | null;
	private readonly labels = new Map<string, PiiCategory>();

	constructor(terms: KnownTerm[], options: KnownTermsDetectorOptions = {}) {
		const minLength = options.minLength ?? 3;
		for (const term of terms) {
			const key = normalizeTerm(term.text);
			if (key.length >= minLength && !this.labels.has(key)) {
				this.labels.set(key, term.label);
			}
		}
		const alternatives = [...this.labels.keys()]
			.sort((a, b) => b.length - a.length)
			.map((key) => key.split(" ").map(escapeRegExp).join(String.raw`\s+`));
		this.pattern = alternatives.length
			? new RegExp(
					String.raw`(?<![\p{L}\p{N}])(?:${alternatives.join("|")})(?![\p{L}\p{N}])`,
					"giu",
				)
			: null;
	}

	detect(text: string): BrowserPiiSpan[] {
		if (!this.pattern) return [];
		const spans: BrowserPiiSpan[] = [];
		this.pattern.lastIndex = 0;
		for (
			let match = this.pattern.exec(text);
			match !== null;
			match = this.pattern.exec(text)
		) {
			const label = this.labels.get(normalizeTerm(match[0]));
			if (label) {
				spans.push({
					start: match.index,
					end: match.index + match[0].length,
					label,
				});
			}
		}
		return spans;
	}
}

export function createKnownTermsPiiDetector(
	terms: KnownTerm[],
	options?: KnownTermsDetectorOptions,
): KnownTermsPiiDetector {
	return new KnownTermsPiiDetector(terms, options);
}

function normalizeTerm(value: string): string {
	return value.trim().replace(/\s+/g, " ").toLowerCase();
}

function escapeRegExp(value: string): string {
	return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
