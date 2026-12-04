import type { BrowserPiiSpan, PiiCategory } from "./types.js";

const WORD = /\p{L}+(?:['’]\p{L}+)*/gu;
// What may join the words of one name: spaces, one hyphen or dash, or an abbreviation's full stop.
const JOIN = /^(?:[ \t]+|[-‐‑–]|\.[ \t]*|\.[-‐‑–])$/u;

/**
 * One word's lookup key: no accents, lower case, "St"/"Ste" read as "Saint"/"Sainte". A name's
 * key is its words' keys joined by spaces, so "Ste-Foy", "Sainte Foy" and "SAINTE-FOY" are one
 * name.
 */
function wordKey(word: string): string {
	const key = word
		.normalize("NFD")
		.replace(/\p{M}/gu, "")
		.toLowerCase()
		.replace(/œ/g, "oe")
		.replace(/æ/g, "ae")
		.replace(/’/g, "'");
	return key === "st" ? "saint" : key === "ste" ? "sainte" : key;
}

/** "Montréal", "d'Or" and "L'Islet" start with a capital; "sur" and "d'or" do not. */
function startsUpper(word: string): boolean {
	return /^(?:\p{L}['’])?\p{Lu}/u.test(word);
}

/** The text's words start with a capital wherever the listed name's words do. */
function capitalsMatch(capitals: boolean[], words: string[]): boolean {
	return capitals.every((capital, k) => !capital || startsUpper(words[k]));
}

interface Word {
	start: number;
	end: number;
	text: string;
	key: string;
}

/**
 * Finds the names of a fixed list in text, as spans of one label. A name must start with a
 * capital, keep the list's capitals ("La Tuque", not "La tuque") and stand on its own: "Québec"
 * in "Hydro-Québec" or "laval" in lower case does not match. An elided article is not part of
 * the name ("l'Estrie", "d'Alma") unless the listed name has it ("L'Assomption"). The longest
 * name wins ("Saint-Jean-sur-Richelieu", not "Saint-Jean").
 */
export class NameList {
	/** Per name key: which of its words start with a capital ("République dominicaine": yes, no). */
	private readonly capitals = new Map<string, boolean[]>();
	/** Every leading run of words of a name, to stop extending a candidate early. */
	private readonly prefixes = new Set<string>();

	constructor(
		names: readonly string[],
		private readonly label: PiiCategory,
	) {
		for (const name of names) {
			const words = [...name.matchAll(WORD)].map((m) => m[0]);
			const keys = words.map(wordKey);
			const key = keys.join(" ");
			if (!this.capitals.has(key))
				this.capitals.set(key, words.map(startsUpper));
			for (let k = 1; k <= keys.length; k += 1)
				this.prefixes.add(keys.slice(0, k).join(" "));
		}
	}

	spans(text: string): BrowserPiiSpan[] {
		const words: Word[] = [...text.matchAll(WORD)].map((m) => ({
			start: m.index,
			end: m.index + m[0].length,
			text: m[0],
			key: wordKey(m[0]),
		}));
		const spans: BrowserPiiSpan[] = [];
		let i = 0;
		while (i < words.length) {
			const { start } = words[i];
			const standsAlone = !/[\p{L}\p{N}'’‐‑–-]/u.test(text[start - 1] ?? "");
			const starts = standsAlone ? [start] : [];
			if (
				standsAlone &&
				/^[ldjLDJ]['’]\p{Lu}/u.test(text.slice(start, start + 3))
			) {
				starts.push(start + 2);
			}
			let matchedTo = -1;
			let matchedStart = start;
			for (const from of starts) {
				matchedTo = this.longestFrom(text, words, i, from);
				if (matchedTo >= 0) {
					matchedStart = from;
					break;
				}
			}
			if (matchedTo >= 0) {
				spans.push({
					start: matchedStart,
					end: words[matchedTo].end,
					label: this.label,
				});
				i = matchedTo + 1;
			} else {
				i += 1;
			}
		}
		return spans;
	}

	/** Index of the last word of the longest listed name starting at `start` in words[i], or -1. */
	private longestFrom(
		text: string,
		words: Word[],
		i: number,
		start: number,
	): number {
		const firstText = text.slice(start, words[i].end);
		let key = start === words[i].start ? words[i].key : wordKey(firstText);
		const matched = [firstText];
		let best = -1;
		for (let j = i; j < words.length; j += 1) {
			if (j > i) {
				if (!JOIN.test(text.slice(words[j - 1].end, words[j].start))) break;
				key = `${key} ${words[j].key}`;
				matched.push(words[j].text);
			}
			if (!this.prefixes.has(key)) break;
			const capitals = this.capitals.get(key);
			// A name followed by more of a hyphenated name is only part of it ("Montréal-Trudeau").
			const continues = /^[-‐‑–]\p{L}/u.test(
				text.slice(words[j].end, words[j].end + 2),
			);
			if (capitals && !continues && capitalsMatch(capitals, matched)) best = j;
		}
		return best;
	}
}
