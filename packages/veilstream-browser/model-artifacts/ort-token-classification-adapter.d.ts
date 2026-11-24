export interface EncodeOptions {
	maxLength: number;
	lowercase: boolean;
}

export interface Encoded {
	inputIds: number[];
	attentionMask: number[];
	tokenTypeIds: number[];
	/** [start, end) of each token in the original text, in UTF-16 units; [0, 0] for special and padding tokens. */
	offsets: [number, number][];
	/** Index of the word each token belongs to; null for special and padding tokens. */
	wordIds: (number | null)[];
}

export interface NormalizedChar {
	ch: string;
	start: number;
	end: number;
}

export function basicTokenize(text: string, lowercase: boolean): NormalizedChar[][];

export function encode(text: string, vocab: Map<string, number>, options: EncodeOptions): Encoded;

export function createDetector(manifest: unknown): Promise<{
	name: string;
	detect(text: string): Promise<{ start: number; end: number; label: string; confidence?: number }[]>;
	destroy(): void;
}>;
