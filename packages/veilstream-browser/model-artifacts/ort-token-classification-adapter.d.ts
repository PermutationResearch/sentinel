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

/** Model labels (array or id->label map) with PER/LOC renamed to PERSON/LOCATION, ordered by id. */
export function normalizeLabels(labels: string[] | Record<string, string>): string[];

export function normalizeThresholds(thresholds: Record<string, number | string>): Record<string, number>;

export interface Span {
	start: number;
	end: number;
	label: string;
	confidence?: number;
}

export function decodeSpans(
	text: string,
	logits: { dims: number[]; data: ArrayLike<number> },
	offsets: [number, number][],
	labels: string[],
	thresholds: Record<string, number>,
	wordIds?: (number | null)[],
): Span[];

export function createDetector(manifest: unknown): Promise<{
	name: string;
	detect(text: string): Promise<{ start: number; end: number; label: string; confidence?: number }[]>;
	destroy(): void;
}>;
