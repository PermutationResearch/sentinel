/**
 * A small TOML reader for agent-harness configuration (Codex `config.toml`).
 *
 * It reads tables, arrays of tables, dotted and quoted keys, basic and literal
 * strings, numbers, booleans, arrays (also across lines) and inline tables.
 * A statement it cannot read (multi-line strings, dates, malformed input) is
 * reported by line number in `unread` and skipped, never guessed, so an audit
 * built on it can say when its view of a file is incomplete.
 */

export type TomlValue = string | number | boolean | TomlValue[] | TomlTable;
export type TomlTable = { [key: string]: TomlValue };
export type TomlRead = { table: TomlTable; unread: number[] };

class Unreadable extends Error {}

function isTable(value: TomlValue | undefined): value is TomlTable {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Text of a line before any `#` that sits outside a string. */
function stripComment(line: string): string {
	let quote: '"' | "'" | null = null;
	for (let i = 0; i < line.length; i++) {
		const c = line[i];
		if (quote === '"' && c === "\\") i++;
		else if (quote && c === quote) quote = null;
		else if (!quote && (c === '"' || c === "'")) quote = c;
		else if (!quote && c === "#") return line.slice(0, i);
	}
	return line;
}

/** Open brackets minus closed ones, outside strings. */
function bracketDepth(text: string): number {
	let depth = 0;
	let quote: '"' | "'" | null = null;
	for (let i = 0; i < text.length; i++) {
		const c = text[i];
		if (quote === '"' && c === "\\") i++;
		else if (quote && c === quote) quote = null;
		else if (!quote && (c === '"' || c === "'")) quote = c;
		else if (!quote && (c === "[" || c === "{")) depth++;
		else if (!quote && (c === "]" || c === "}")) depth--;
	}
	return depth;
}

class Cursor {
	constructor(
		readonly text: string,
		public at = 0,
	) {}
	skipSpace(newlines = false): void {
		while (this.at < this.text.length) {
			const c = this.text[this.at];
			if (c === " " || c === "\t" || (newlines && (c === "\n" || c === "\r")))
				this.at++;
			else break;
		}
	}
	peek(): string {
		return this.text[this.at] ?? "";
	}
	startsWith(token: string): boolean {
		return this.text.startsWith(token, this.at);
	}
	expect(token: string): void {
		if (!this.startsWith(token)) throw new Unreadable(`expected ${token}`);
		this.at += token.length;
	}
	done(): boolean {
		this.skipSpace(true);
		return this.at >= this.text.length;
	}
}

const ESCAPES: Record<string, string> = {
	b: "\b",
	t: "\t",
	n: "\n",
	f: "\f",
	r: "\r",
	'"': '"',
	"\\": "\\",
};

function readBasicString(cursor: Cursor): string {
	if (cursor.startsWith('"""')) throw new Unreadable("multi-line string");
	cursor.expect('"');
	let out = "";
	while (cursor.at < cursor.text.length) {
		const c = cursor.text[cursor.at++];
		if (c === '"') return out;
		if (c === "\n") break;
		if (c !== "\\") {
			out += c;
			continue;
		}
		const e = cursor.text[cursor.at++];
		if (e === "u" || e === "U") {
			const size = e === "u" ? 4 : 8;
			const hex = cursor.text.slice(cursor.at, cursor.at + size);
			if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== size)
				throw new Unreadable("bad unicode escape");
			out += String.fromCodePoint(Number.parseInt(hex, 16));
			cursor.at += size;
		} else if (e in ESCAPES) out += ESCAPES[e];
		else throw new Unreadable("bad escape");
	}
	throw new Unreadable("unterminated string");
}

function readLiteralString(cursor: Cursor): string {
	if (cursor.startsWith("'''")) throw new Unreadable("multi-line string");
	cursor.expect("'");
	const end = cursor.text.indexOf("'", cursor.at);
	const newline = cursor.text.indexOf("\n", cursor.at);
	if (end === -1 || (newline !== -1 && newline < end))
		throw new Unreadable("unterminated string");
	const out = cursor.text.slice(cursor.at, end);
	cursor.at = end + 1;
	return out;
}

function readKeyPart(cursor: Cursor): string {
	cursor.skipSpace();
	const c = cursor.peek();
	if (c === '"') return readBasicString(cursor);
	if (c === "'") return readLiteralString(cursor);
	const match = /^[A-Za-z0-9_-]+/.exec(cursor.text.slice(cursor.at));
	if (!match) throw new Unreadable("expected a key");
	cursor.at += match[0].length;
	return match[0];
}

function readKey(cursor: Cursor): string[] {
	const parts = [readKeyPart(cursor)];
	cursor.skipSpace();
	while (cursor.peek() === ".") {
		cursor.at++;
		parts.push(readKeyPart(cursor));
		cursor.skipSpace();
	}
	return parts;
}

function readValue(cursor: Cursor): TomlValue {
	cursor.skipSpace();
	const c = cursor.peek();
	if (c === '"') return readBasicString(cursor);
	if (c === "'") return readLiteralString(cursor);
	if (c === "[") return readArray(cursor);
	if (c === "{") return readInlineTable(cursor);
	const rest = cursor.text.slice(cursor.at);
	const bool = /^(true|false)(?![A-Za-z0-9_-])/.exec(rest);
	if (bool) {
		cursor.at += bool[0].length;
		return bool[0] === "true";
	}
	const number =
		/^[+-]?(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|(?:\d[\d_]*)(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?|inf|nan)(?![A-Za-z0-9:_-])/.exec(
			rest,
		);
	if (number) {
		cursor.at += number[0].length;
		const raw = number[0].replaceAll("_", "");
		if (/inf$/.test(raw)) return raw.startsWith("-") ? -Infinity : Infinity;
		if (/nan$/.test(raw)) return Number.NaN;
		if (/^[+-]?0[xob]/.test(raw)) {
			const sign = raw.startsWith("-") ? -1 : 1;
			return sign * Number(raw.replace(/^[+-]/, ""));
		}
		return Number(raw);
	}
	throw new Unreadable("unsupported value");
}

function readArray(cursor: Cursor): TomlValue[] {
	cursor.expect("[");
	const out: TomlValue[] = [];
	for (;;) {
		cursor.skipSpace(true);
		if (cursor.peek() === "]") {
			cursor.at++;
			return out;
		}
		out.push(readValue(cursor));
		cursor.skipSpace(true);
		if (cursor.peek() === ",") cursor.at++;
		else if (cursor.peek() !== "]") throw new Unreadable("expected , or ]");
	}
}

function assign(table: TomlTable, path: string[], value: TomlValue): void {
	let target = table;
	for (const part of path.slice(0, -1)) {
		const next = target[part];
		if (next === undefined) target[part] = {};
		else if (!isTable(next)) throw new Unreadable("key is not a table");
		target = target[part] as TomlTable;
	}
	const last = path[path.length - 1];
	if (last in target) throw new Unreadable("duplicate key");
	target[last] = value;
}

function readInlineTable(cursor: Cursor): TomlTable {
	cursor.expect("{");
	const out: TomlTable = {};
	cursor.skipSpace(true);
	if (cursor.peek() === "}") {
		cursor.at++;
		return out;
	}
	for (;;) {
		const key = readKey(cursor);
		cursor.skipSpace();
		cursor.expect("=");
		assign(out, key, readValue(cursor));
		cursor.skipSpace(true);
		if (cursor.peek() === ",") {
			cursor.at++;
			continue;
		}
		cursor.expect("}");
		return out;
	}
}

/** The table a header names, creating tables along the way. */
function tableAt(
	root: TomlTable,
	path: string[],
	arrayItem: boolean,
): TomlTable {
	let target = root;
	for (const [index, part] of path.entries()) {
		const last = index === path.length - 1;
		let next = target[part];
		if (last && arrayItem) {
			if (next === undefined) next = target[part] = [];
			if (!Array.isArray(next)) throw new Unreadable("not an array of tables");
			const item: TomlTable = {};
			next.push(item);
			return item;
		}
		if (next === undefined) next = target[part] = {};
		if (Array.isArray(next)) {
			const item = next[next.length - 1];
			if (!isTable(item)) throw new Unreadable("not a table");
			target = item;
		} else if (isTable(next)) target = next;
		else throw new Unreadable("not a table");
	}
	return target;
}

export function readToml(text: string): TomlRead {
	const root: TomlTable = {};
	const unread: number[] = [];
	const lines = text.split(/\r?\n/);
	let current: TomlTable | null = root;
	let i = 0;
	while (i < lines.length) {
		const first = i + 1;
		let statement = stripComment(lines[i]).trim();
		i++;
		// An array or inline table may continue on the following lines.
		while (bracketDepth(statement) > 0 && i < lines.length) {
			statement += `\n${stripComment(lines[i])}`;
			i++;
		}
		if (statement === "") continue;
		// A multi-line string is not read; skip to its closing delimiter so its
		// contents are never taken for keys.
		for (const delimiter of ['"""', "'''"]) {
			if (statement.split(delimiter).length % 2 === 0) {
				while (i < lines.length && !lines[i].includes(delimiter)) i++;
				i = Math.min(i + 1, lines.length);
			}
		}
		// Lines first..i (1-based) make up this statement.
		const lineNumbers = Array.from(
			{ length: i - first + 1 },
			(_, k) => first + k,
		);
		try {
			const cursor = new Cursor(statement);
			if (statement.startsWith("[")) {
				const arrayItem = statement.startsWith("[[");
				cursor.expect(arrayItem ? "[[" : "[");
				const path = readKey(cursor);
				cursor.expect(arrayItem ? "]]" : "]");
				if (!cursor.done()) throw new Unreadable("text after header");
				current = tableAt(root, path, arrayItem);
			} else {
				if (!current) throw new Unreadable("key under an unread header");
				const key = readKey(cursor);
				cursor.skipSpace();
				cursor.expect("=");
				const value = readValue(cursor);
				if (!cursor.done()) throw new Unreadable("text after value");
				assign(current, key, value);
			}
		} catch (error) {
			if (!(error instanceof Unreadable)) throw error;
			unread.push(...lineNumbers);
			// Keys after an unread header belong to a table we cannot place.
			if (statement.startsWith("[")) current = null;
		}
	}
	return { table: root, unread };
}
