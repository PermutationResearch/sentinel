/**
 * PII detection: span extraction from text.
 *
 * TypeScript replacement for the Python transformers-based detector.
 * Uses regex heuristics covering the most common PII categories.
 */

export interface Span {
	start: number;
	end: number;
	label: string;
	text: string;
}

export interface Detector {
	detect(text: string): Span[];
}

// ─── Regex patterns ───────────────────────────────────────────────────────────

const PATTERNS: Array<{ label: string; re: RegExp }> = [
	// Email — must come before URL to avoid partial overlap
	{
		label: "EMAIL",
		re: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
	},
	// URL (http/https/ftp with optional path)
	{
		label: "URL",
		re: /https?:\/\/[^\s<>"']+|ftp:\/\/[^\s<>"']+/g,
	},
	// Phone — international and North American formats
	{
		label: "PHONE",
		re: /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}|\+\d{1,3}[-.\s]\d{1,4}[-.\s]\d{2,4}[-.\s]\d{2,4}/g,
	},
	// Credit / debit card (Luhn-ish 13-19 digit groups)
	{
		label: "CREDIT_CARD",
		re: /\b(?:\d[ -]?){13,19}\b/g,
	},
	// US SSN
	{
		label: "SSN",
		re: /\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/g,
	},
	// Bank / IBAN account numbers (basic heuristic)
	{
		label: "ACCOUNT_NUMBER",
		re: /\b[A-Z]{2}\d{2}[A-Z0-9]{1,30}\b|\baccount\s*(?:number|#|no\.?)\s*[:\s]?\d{6,18}\b/gi,
	},
	// ISO-style date YYYY-MM-DD and common variants
	{
		label: "DATE",
		re: /\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b|\b\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\b|\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4}\b/gi,
	},
	// IP address
	{
		label: "IP_ADDRESS",
		re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
	},
	// Person name heuristic: two or three capitalised words preceded by a name-introducing keyword.
	// No `i` flag so [A-Z] stays uppercase-only; keywords use explicit case variants.
	{
		label: "PERSON",
		re: /(?:(?:[Mm]y name is|[Ii](?: am|'m)|[Cc]all me|[Tt]his is|[Cc]ontact(?:ed)?|[Ff]rom|[Bb]y|[Aa]uthor|[Ss]igned|[Rr]egards,?)\s+)([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){1,2})/g,
	},
];

// ─── RegexDetector ────────────────────────────────────────────────────────────

export class RegexDetector implements Detector {
	detect(text: string): Span[] {
		const spans: Span[] = [];

		for (const { label, re } of PATTERNS) {
			// Reset lastIndex so the regex is reusable across calls
			re.lastIndex = 0;
			let m = re.exec(text);
			while (m !== null) {
				// For patterns with a capture group (PERSON), use group 1 position
				const captureStart =
					m.index + (m[0].length - (m[1]?.length ?? m[0].length));
				const start = m[1] !== undefined ? captureStart : m.index;
				const end = start + (m[1]?.length ?? m[0].length);
				spans.push({ start, end, label, text: m[1] ?? m[0] });
				m = re.exec(text);
			}
		}

		return deduplicateSpans(spans);
	}
}

/** Remove overlapping spans, preferring longer matches and earlier labels. */
function deduplicateSpans(spans: Span[]): Span[] {
	// Sort by start position, then by length descending
	spans.sort(
		(a, b) => a.start - b.start || b.end - b.start - (a.end - a.start),
	);
	const result: Span[] = [];
	let lastEnd = -1;
	for (const span of spans) {
		if (span.start >= lastEnd) {
			result.push(span);
			lastEnd = span.end;
		}
	}
	return result;
}
