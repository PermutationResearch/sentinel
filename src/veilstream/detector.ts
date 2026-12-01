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

/**
 * A pattern either matches the whole value, or marks the value with capture
 * group 1 (compiled with the `d` flag so the group's exact offsets are known).
 * `validate` rejects matches that only look like the label.
 */
interface Pattern {
	label: string;
	re: RegExp;
	validate?: (value: string) => boolean;
	/**
	 * Match against the original text. Other patterns see a lone line break
	 * as a space, so a value wrapped onto the next line is still one value.
	 */
	raw?: boolean;
}

/**
 * One capitalised name word, accents and hyphenated parts included. A word
 * followed by a colon is a form label ("Adresse:"), never part of a value.
 */
const NAME_WORD = String.raw`\p{Lu}[\p{Ll}'’]+(?:-\p{Lu}[\p{Ll}'’]+)*(?![\p{L}'’-])(?![ \t]*:)`;
/**
 * Words of a name or street are separated by spaces or tabs. Patterns see a
 * single line break as a space, so a wrapped name still matches, while a
 * blank line between two form fields keeps them apart.
 */
const NAME_GAP = String.raw`[ \t]+`;
const FULL_NAME = `${NAME_WORD}(?:${NAME_GAP}${NAME_WORD}){1,2}`;
/** Words that introduce a person's name, in English and French. */
const NAME_INTRO = `(?:[Mm]y name is|[Ii](?: am|'m)|[Cc]all me|[Tt]his is|[Cc]ontact(?:ed)?:?|[Ff]rom|[Bb]y|[Aa]uthor:?|[Ss]igned|[Rr]egards,?|[Jj]e m'appelle|[Jj]e m’appelle|[Mm]on nom est|[Mm]oi c'est|[Jj]e suis)`;
/** Courtesy titles followed by a surname, or a full name. */
const HONORIFIC = String.raw`(?:M\.|Mme|Mlle|Mr\.?|Mrs\.?|Ms\.?|Dr\.?)`;
/** JSON or key: value fields that hold a person's name. */
const NAME_KEY = `(?:name|full_?name|first_?name|last_?name|nom|pr[ée]nom|client|customer)`;
/** French street types, which come before the street name. */
const FR_STREET = String.raw`(?:[Rr]ue|[Bb]oulevard|[Bb]oul\.?|[Bb]d|[Aa]venue|[Aa]v\.?|[Cc]hemin|[Cc]h\.?|[Pp]lace|[Cc][ôo]te|[Rr]ang|[Rr]oute|[Mm]ont[ée]e|[Aa]ll[ée]e|[Ii]mpasse|[Pp]romenade|[Cc]roissant|[Tt]errasse)`;
/** English street types, which come after the street name. */
const EN_STREET = String.raw`(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Lane|Ln\.?|Drive|Dr\.?|Court|Ct\.?|Place|Pl\.?|Way|Circle|Cir\.?|Terrace|Ter\.?|Parkway|Pkwy\.?|Crescent|Cres\.?)`;
const STREET_DIRECTION = String.raw`(?:[ \t]+(?:Est|Ouest|Nord|Sud|East|West|North|South|[NSEWO]))?`;

/** Canadian SINs carry a Luhn check digit. */
function luhnValid(value: string): boolean {
	const digits = value.replace(/\D/g, "");
	let sum = 0;
	for (let i = 0; i < digits.length; i++) {
		let d = Number(digits[digits.length - 1 - i]);
		if (i % 2 === 1) {
			d *= 2;
			if (d > 9) d -= 9;
		}
		sum += d;
	}
	return digits.length > 0 && sum % 10 === 0;
}

const PATTERNS: Pattern[] = [
	// Email — must come before URL to avoid partial overlap. A line break may
	// sit on either side of the @ when a client wraps a long address.
	{
		label: "EMAIL",
		re: /[a-zA-Z0-9._%+-]+(?:[ \t]*\n[ \t]*)?@(?:[ \t]*\n[ \t]*)?[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
		raw: true,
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
	// Canadian SIN / NAS named as such, in any 9-digit format ("sin":"046454286").
	{
		label: "SIN",
		re: /\b(?:SIN|NAS|social insurance(?: number)?|(?:num[ée]ro d['’])?assurance sociale)\b\W{0,20}?(\d{3}[-\s]?\d{3}[-\s]?\d{3})\b/dgi,
	},
	// A grouped 9-digit number with a valid SIN check digit, keyword or not.
	{
		label: "SIN",
		re: /\b\d{3}[-\s]\d{3}[-\s]\d{3}\b/g,
		validate: luhnValid,
	},
	// Street address, French order: number, street type, name ("88 boulevard René-Lévesque Est").
	{
		label: "ADDRESS",
		re: new RegExp(
			String.raw`\b\d{1,6}[A-Za-z]?,?${NAME_GAP}${FR_STREET}${NAME_GAP}(?:(?:de|du|des|la|le|l'|d')[ \t]*)?${NAME_WORD}(?:${NAME_GAP}${NAME_WORD}){0,4}${STREET_DIRECTION}(?![\p{L}])`,
			"gu",
		),
	},
	// Street address, English order: number, name, street type ("77 Main Street").
	{
		label: "ADDRESS",
		re: new RegExp(
			String.raw`\b\d{1,6}[A-Za-z]?${NAME_GAP}(?:${NAME_WORD}${NAME_GAP}){1,5}${EN_STREET}${STREET_DIRECTION}(?![\p{L}])`,
			"gu",
		),
	},
	// Canadian postal code ("H3G 1P1").
	{
		label: "POSTAL_CODE",
		re: /\b[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][ -]?\d[ABCEGHJ-NPRSTV-Z]\d\b/g,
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
	// Person names. No `i` flag, so a name word must start with a capital;
	// keywords spell out their case variants.
	// Two or three name words after an introduction ("je m'appelle Élodie Gagnon-Bouchard").
	{
		label: "PERSON",
		re: new RegExp(`${NAME_INTRO}${NAME_GAP}(${FULL_NAME})`, "dgu"),
	},
	// A courtesy title and a surname or full name ("Mme Gagnon", "Dr. Paul Roy").
	{
		label: "PERSON",
		re: new RegExp(
			String.raw`(?<![\p{L}])${HONORIFIC}${NAME_GAP}(${NAME_WORD}(?:${NAME_GAP}${NAME_WORD}){0,2})`,
			"dgu",
		),
	},
	// A quoted name field in JSON or code ("name":"Paul Roy").
	{
		label: "PERSON",
		re: new RegExp(
			String.raw`["']${NAME_KEY}["']\s*:\s*["']([^"'\n]{2,60})["']`,
			"dgi",
		),
	},
	// An unquoted name field ("Name: Paul Roy", "Nom : Élodie Gagnon").
	{
		label: "PERSON",
		re: new RegExp(
			String.raw`(?<![\p{L}])(?:[Nn]ame|[Ff]ull [Nn]ame|[Nn]om|[Pp]r[ée]nom)[ \t]*:[ \t]*(${NAME_WORD}(?:${NAME_GAP}${NAME_WORD}){0,2})`,
			"dgu",
		),
	},
];

// ─── RegexDetector ────────────────────────────────────────────────────────────

export class RegexDetector implements Detector {
	detect(text: string): Span[] {
		const spans: Span[] = [];
		// A lone line break becomes a space so wrapped values match; blank lines
		// stay. Same length as `text`, so offsets here are offsets into `text`.
		const flat = text.replace(/\r/g, " ").replace(/(?<!\n)\n(?!\n)/g, " ");

		for (const { label, re, validate, raw } of PATTERNS) {
			const haystack = raw ? text : flat;
			// Reset lastIndex so the regex is reusable across calls
			re.lastIndex = 0;
			let m = re.exec(haystack);
			while (m !== null) {
				// Patterns with a capture group mark the value with group 1.
				const [start, matchEnd] = m.indices?.[1] ?? [
					m.index,
					m.index + m[0].length,
				];
				// A separator may trail the value (a line break before the next
				// line); leave it in place so the masked text keeps its layout.
				let end = matchEnd;
				while (end > start && /\s/.test(text[end - 1])) end--;
				const value = text.slice(start, end);
				if (!validate || validate(value)) {
					spans.push({ start, end, label, text: value });
				}
				m = re.exec(haystack);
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
