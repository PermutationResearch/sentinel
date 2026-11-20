/**
 * Streaming pseudonym reversal.
 *
 * Maintains a frontier of active trie walks. A buffer position is confirmed
 * (safe to emit) when every surviving walk is at a leaf — no future character
 * can extend any match that starts before that position.
 *
 * Direct TypeScript port of veilstream stream.py.
 */

// ─── Trie ─────────────────────────────────────────────────────────────────────

class TrieNode {
	children = new Map<string, TrieNode>();
	value: string | null = null;
}

export class PseudonymTrie {
	readonly root = new TrieNode();
	private _size = 0;

	get size(): number {
		return this._size;
	}

	insert(pseudonym: string, real: string): void {
		if (!pseudonym) return;
		let node = this.root;
		for (const ch of pseudonym) {
			let next = node.children.get(ch);
			if (!next) {
				next = new TrieNode();
				node.children.set(ch, next);
			}
			node = next;
		}
		if (node.value === null) this._size++;
		node.value = real;
	}

	/** Returns [matchLength, realValue] for the longest pseudonym at text[start:]. */
	longestMatch(text: string, start = 0): [number, string | null] {
		let node = this.root;
		let bestLen = 0,
			bestValue: string | null = null;
		for (let i = start; i < text.length; i++) {
			const child = node.children.get(text[i]);
			if (!child) break;
			node = child;
			if (node.value !== null) {
				bestLen = i - start + 1;
				bestValue = node.value;
			}
		}
		return [bestLen, bestValue];
	}
}

export function buildTrie(mapping: Record<string, string>): PseudonymTrie {
	const trie = new PseudonymTrie();
	for (const [pseudo, real] of Object.entries(mapping))
		trie.insert(pseudo, real);
	return trie;
}

export function substitute(text: string, trie: PseudonymTrie): string {
	if (trie.size === 0 || !text) return text;
	const out: string[] = [];
	let i = 0;
	while (i < text.length) {
		const [len, val] = trie.longestMatch(text, i);
		if (len > 0 && val !== null) {
			out.push(val);
			i += len;
		} else {
			out.push(text[i]);
			i++;
		}
	}
	return out.join("");
}

// ─── StreamDeanonymizer ───────────────────────────────────────────────────────

/**
 * Incrementally reverse pseudonyms in a character stream.
 * Handles pseudonyms that straddle chunk boundaries without buffering
 * more than `maxBuffer` characters.
 */
export class StreamDeanonymizer {
	private readonly trie: PseudonymTrie;
	private readonly empty: boolean;
	private readonly maxBuffer: number;
	private buffer = "";
	/** Active trie walks: [bufferStartIndex, currentNode] */
	private frontier: Array<[number, TrieNode]> = [];
	private lastConfirmed = 0;

	constructor(
		mapping: Record<string, string>,
		opts: { maxBuffer?: number } = {},
	) {
		this.maxBuffer = opts.maxBuffer ?? 1024;
		if (this.maxBuffer <= 0) throw new Error("maxBuffer must be positive");
		this.trie = buildTrie(mapping);
		this.empty = this.trie.size === 0;
	}

	feed(chunk: string): string {
		if (this.empty) return chunk;
		if (!chunk) return "";
		for (const ch of chunk) this._consume(ch);
		if (this.buffer.length > this.maxBuffer) {
			const forced = substitute(this.buffer, this.trie);
			this.buffer = "";
			this.frontier = [];
			this.lastConfirmed = 0;
			return forced;
		}
		return this._drainConfirmed();
	}

	flush(): string {
		if (this.empty || !this.buffer) {
			this.buffer = "";
			this.frontier = [];
			this.lastConfirmed = 0;
			return "";
		}
		const tail = substitute(this.buffer, this.trie);
		this.buffer = "";
		this.frontier = [];
		this.lastConfirmed = 0;
		return tail;
	}

	reset(): void {
		this.buffer = "";
		this.frontier = [];
		this.lastConfirmed = 0;
	}

	private _consume(ch: string): void {
		this.buffer += ch;
		const position = this.buffer.length - 1;

		// Advance existing walks
		const newFrontier: Array<[number, TrieNode]> = [];
		for (const [k, node] of this.frontier) {
			const nxt = node.children.get(ch);
			if (nxt) newFrontier.push([k, nxt]);
		}
		// Start new walk from root if this char is a trie entry point
		const rootChild = this.trie.root.children.get(ch);
		if (rootChild) newFrontier.push([position, rootChild]);
		this.frontier = newFrontier;

		// Confirmed up to here if no active walk can still extend
		if (this.frontier.every(([, node]) => node.children.size === 0)) {
			this.lastConfirmed = this.buffer.length;
		}
	}

	private _drainConfirmed(): string {
		const r = this.lastConfirmed;
		if (r === 0) return "";
		const emit = substitute(this.buffer.slice(0, r), this.trie);
		this.buffer = this.buffer.slice(r);
		this.frontier = this.frontier
			.filter(([k]) => k >= r)
			.map(([k, node]) => [k - r, node]);
		this.lastConfirmed = 0;
		return emit;
	}

	/** Sync iterator over an iterable of chunks. */
	*processIter(chunks: Iterable<string>): Generator<string> {
		for (const chunk of chunks) {
			const out = this.feed(chunk);
			if (out) yield out;
		}
		const tail = this.flush();
		if (tail) yield tail;
	}

	/** Async generator over an async iterable of chunks. */
	async *processAsync(chunks: AsyncIterable<string>): AsyncGenerator<string> {
		for await (const chunk of chunks) {
			const out = this.feed(chunk);
			if (out) yield out;
		}
		const tail = this.flush();
		if (tail) yield tail;
	}

	/** Build a Web-API TransformStream that deanonymizes UTF-8 bytes. */
	toTransformStream(): TransformStream<Uint8Array, Uint8Array> {
		const enc = new TextEncoder();
		const dec = new TextDecoder();
		return new TransformStream<Uint8Array, Uint8Array>({
			transform: (chunk, controller) => {
				const out = this.feed(dec.decode(chunk, { stream: true }));
				if (out) controller.enqueue(enc.encode(out));
			},
			flush: (controller) => {
				const remainder = dec.decode();
				if (remainder) {
					const out = this.feed(remainder);
					if (out) controller.enqueue(enc.encode(out));
				}
				const tail = this.flush();
				if (tail) controller.enqueue(enc.encode(tail));
			},
		});
	}
}
