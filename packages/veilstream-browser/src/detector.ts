import type { BrowserPiiSpan, LocalPiiDetector } from "./types.js";

interface Pattern {
	label: string;
	re: RegExp;
}

const PATTERNS: Pattern[] = [
	{
		label: "EMAIL",
		re: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
	},
	{
		label: "URL",
		re: /https?:\/\/[^\s<>"']+|ftp:\/\/[^\s<>"']+/g,
	},
	{
		label: "PHONE",
		re: /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}|\+\d{1,3}[-.\s]\d{1,4}[-.\s]\d{2,4}[-.\s]\d{2,4}/g,
	},
	{
		label: "CREDIT_CARD",
		re: /\b(?:\d[ -]?){13,19}\b/g,
	},
	{
		label: "SSN",
		re: /\b\d{3}[-\s]\d{2}[-\s]\d{4}\b/g,
	},
	{
		label: "ACCOUNT_NUMBER",
		re: /\b[A-Z]{2}\d{2}[A-Z0-9]{1,30}\b|\baccount\s*(?:number|#|no\.?)\s*[:\s]?\d{6,18}\b/gi,
	},
	{
		label: "ACCOUNT_NUMBER",
		re: /\bACCT-\d{6,18}\b/g,
	},
	{
		label: "ADDRESS",
		re: /\b\d{1,6}\s+(?:(?:[A-Z][a-z0-9'.-]+|[A-Z]{2,})\s+){1,7}(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Lane|Ln\.?|Drive|Dr\.?|Court|Ct\.?|Place|Pl\.?|Way|Circle|Cir\.?|Terrace|Ter\.?|Parkway|Pkwy\.?|Rue|Calle|Camino|Strasse|Straße)\b(?:,\s*[A-Z][A-Za-z'. -]+){0,2}(?:\s+[A-Z]\d[A-Z][ -]?\d[A-Z]\d|\s+\d{5}(?:-\d{4})?)?/g,
	},
	{
		label: "ADDRESS",
		re: /\b\d{1,6}\s+(?:[Rr]ue|Calle)\s+\p{Lu}[\p{L}0-9'.-]+(?:\s+\p{Lu}[\p{L}0-9'.-]+){0,4}\b/gu,
	},
	{
		label: "ADDRESS",
		re: /\b(?:Via|Rua|Calle)\s+\p{Lu}[\p{L}0-9'.-]+(?:\s+\p{Lu}[\p{L}0-9'.-]+){0,4}\s+\d{1,6}\b/gu,
	},
	{
		label: "ADDRESS",
		re: /\b\p{Lu}[\p{Ll}]+(?:strasse|straße)\s+\d{1,6}\b/gu,
	},
	{
		label: "DATE",
		re: /\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b|\b\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\b|\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4}\b/gi,
	},
	{
		label: "IP_ADDRESS",
		re: /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g,
	},
	{
		label: "PERSON",
		re: /(?:(?:[Mm]y name is|[Ii](?: am|'m)|[Cc]all me|[Tt]his is|[Cc]ontact(?:ed)?|[Ff]rom|[Bb]y|[Aa]uthor|[Ss]igned|[Rr]egards,?)\s+)([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){1,2})/g,
	},
];

export class RegexPiiDetector implements LocalPiiDetector {
	readonly name = "regex";

	detect(text: string): BrowserPiiSpan[] {
		const spans: BrowserPiiSpan[] = [];

		for (const { label, re } of PATTERNS) {
			re.lastIndex = 0;
			let match = re.exec(text);
			while (match !== null) {
				const matchedText = match[1] ?? match[0];
				const captureOffset = match[0].length - matchedText.length;
				const start = match.index + (match[1] ? captureOffset : 0);
				spans.push({ start, end: start + matchedText.length, label });
				match = re.exec(text);
			}
		}

		return deduplicateSpans(spans);
	}
}

export function deduplicateSpans(spans: BrowserPiiSpan[]): BrowserPiiSpan[] {
	return [...spans]
		.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start))
		.reduce<BrowserPiiSpan[]>((accepted, span) => {
			const last = accepted.at(-1);
			if (!last || span.start >= last.end) accepted.push(span);
			return accepted;
		}, []);
}
