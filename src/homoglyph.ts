/**
 * Homoglyph and zero-width character normalization.
 *
 * Eliminates the cheapest Unicode-evasion class before injection classification
 * (arXiv:2504.11168 — homoglyphs + zero-width spaces achieve 100% evasion against
 * PromptGuard and Azure Prompt Shield when not normalized first).
 *
 * Covers:
 *   – Cyrillic / Greek / Armenian lookalikes → ASCII equivalents
 *   – Fullwidth ASCII variants (U+FF01–FF5E)
 *   – Zero-width / invisible joiners → stripped
 *   – Non-breaking spaces → regular space
 *
 * Apply BEFORE NFKC normalisation so both steps work in concert.
 */

const HOMOGLYPHS: [string, string][] = [
	// ── Cyrillic → Latin ──────────────────────────────────────────────────────
	["\u0430", "a"],
	["\u0435", "e"],
	["\u043E", "o"],
	["\u0440", "r"],
	["\u0441", "c"],
	["\u0443", "y"],
	["\u0445", "x"],
	["\u0456", "i"],
	["\u0458", "j"],
	["\u04CF", "l"],
	["\u0400", "E"],
	["\u0401", "E"],
	["\u0405", "S"],
	["\u0406", "I"],
	["\u0408", "J"],
	["\u040D", "N"],
	["\u0410", "A"],
	["\u0412", "B"],
	["\u0415", "E"],
	["\u041A", "K"],
	["\u041C", "M"],
	["\u041D", "H"],
	["\u041E", "O"],
	["\u041F", "P"],
	["\u0420", "R"],
	["\u0421", "C"],
	["\u0422", "T"],
	["\u0423", "Y"],
	["\u0425", "X"],
	// ── Greek → Latin ─────────────────────────────────────────────────────────
	["\u03BF", "o"],
	["\u03C1", "p"],
	["\u03B1", "a"],
	["\u03B5", "e"],
	["\u03BD", "v"],
	["\u03C5", "u"],
	["\u03B9", "i"],
	["\u0391", "A"],
	["\u0392", "B"],
	["\u0395", "E"],
	["\u0396", "Z"],
	["\u0397", "H"],
	["\u0399", "I"],
	["\u039A", "K"],
	["\u039C", "M"],
	["\u039D", "N"],
	["\u039F", "O"],
	["\u03A1", "P"],
	["\u03A4", "T"],
	["\u03A5", "Y"],
	["\u03A7", "X"],
	// ── Armenian lookalikes ───────────────────────────────────────────────────
	["\u0555", "O"],
	["\u0548", "O"],
	["\u054D", "S"],
	["\u054C", "R"],
	// ── Fullwidth ASCII (NFKC already handles these, but belt-and-suspenders) ─
	["\uFF21", "A"],
	["\uFF22", "B"],
	["\uFF23", "C"],
	["\uFF24", "D"],
	["\uFF25", "E"],
	["\uFF26", "F"],
	["\uFF27", "G"],
	["\uFF28", "H"],
	["\uFF29", "I"],
	["\uFF2A", "J"],
	["\uFF2B", "K"],
	["\uFF2C", "L"],
	["\uFF2D", "M"],
	["\uFF2E", "N"],
	["\uFF2F", "O"],
	["\uFF30", "P"],
	["\uFF31", "Q"],
	["\uFF32", "R"],
	["\uFF33", "S"],
	["\uFF34", "T"],
	["\uFF35", "U"],
	["\uFF36", "V"],
	["\uFF37", "W"],
	["\uFF38", "X"],
	["\uFF39", "Y"],
	["\uFF3A", "Z"],
	["\uFF41", "a"],
	["\uFF42", "b"],
	["\uFF43", "c"],
	["\uFF44", "d"],
	["\uFF45", "e"],
	["\uFF46", "f"],
	["\uFF47", "g"],
	["\uFF48", "h"],
	["\uFF49", "i"],
	["\uFF4A", "j"],
	["\uFF4B", "k"],
	["\uFF4C", "l"],
	["\uFF4D", "m"],
	["\uFF4E", "n"],
	["\uFF4F", "o"],
	["\uFF50", "p"],
	["\uFF51", "q"],
	["\uFF52", "r"],
	["\uFF53", "s"],
	["\uFF54", "t"],
	["\uFF55", "u"],
	["\uFF56", "v"],
	["\uFF57", "w"],
	["\uFF58", "x"],
	["\uFF59", "y"],
	["\uFF5A", "z"],
	// ── Zero-width / invisible characters → strip ─────────────────────────────
	["\u200B", ""],
	["\u200C", ""],
	["\u200D", ""],
	["\uFEFF", ""],
	["\u00AD", ""],
	["\u2060", ""],
	["\u180E", ""],
	["\u034F", ""],
	["\u2061", ""],
	["\u2062", ""],
	["\u2063", ""],
	["\u2064", ""],
	// ── Non-breaking / special spaces → regular space ─────────────────────────
	["\u00A0", " "],
	["\u202F", " "],
	["\u2007", " "],
	["\u2008", " "],
	["\u2009", " "],
	["\u200A", " "],
	["\u3000", " "],
];

const HOMOGLYPH_MAP = new Map<string, string>(HOMOGLYPHS);

/**
 * Replace homoglyphs and strip zero-width characters.
 * Call BEFORE `.normalize('NFKC')` so both steps work together.
 */
export function normalizeHomoglyphs(text: string): string {
	let result = "";
	for (const ch of text) {
		const mapped = HOMOGLYPH_MAP.get(ch);
		result += mapped !== undefined ? mapped : ch;
	}
	return result;
}
