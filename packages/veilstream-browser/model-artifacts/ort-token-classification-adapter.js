const DEFAULT_MAX_LENGTH = 160;
const DEFAULT_WINDOW_OVERLAP = 32;

export async function createDetector(manifest) {
	const ort = await loadOrt(manifest);
	configureWasm(manifest, ort);

	const [session, vocab, labels] = await Promise.all([
		ort.InferenceSession.create(manifest.runtime.modelUrl, {
			executionProviders: ["wasm"],
		}),
		loadVocab(manifest),
		loadLabels(manifest),
	]);
	const inputNames = new Set(session.inputNames || []);
	const options = {
		maxLength: manifest.tokenizer?.maxLength || DEFAULT_MAX_LENGTH,
		windowOverlap: manifest.tokenizer?.windowOverlap ?? DEFAULT_WINDOW_OVERLAP,
		lowercase: manifest.tokenizer?.lowercase !== false,
		labels,
		thresholds: normalizeThresholds(manifest.thresholds || {}),
		outsideLogitBias: manifest.outsideLogitBias ?? 0,
	};

	async function run(encoded) {
		const feeds = {};
		if (inputNames.has("input_ids")) {
			feeds.input_ids = tensor(ort, encoded.inputIds, [1, encoded.inputIds.length]);
		}
		if (inputNames.has("attention_mask")) {
			feeds.attention_mask = tensor(ort, encoded.attentionMask, [1, encoded.attentionMask.length]);
		}
		if (inputNames.has("token_type_ids")) {
			feeds.token_type_ids = tensor(ort, encoded.tokenTypeIds, [1, encoded.tokenTypeIds.length]);
		}
		const outputs = await session.run(feeds);
		return outputs.logits || outputs[Object.keys(outputs)[0]];
	}

	return {
		name: "onnx-wasm",
		detect(text) {
			return detectInWindows(text, vocab, run, options);
		},
		destroy() {
			session.release?.();
		},
	};
}

async function loadOrt(manifest) {
	if (globalThis.ort) return globalThis.ort;
	if (!manifest.runtime.ortJsUrl) {
		throw new Error("manifest.runtime.ortJsUrl is required when globalThis.ort is not present");
	}
	const module = await import(manifest.runtime.ortJsUrl);
	return module.default || module;
}

function configureWasm(manifest, ort) {
	if (!manifest.runtime.wasmUrl || !ort.env?.wasm) return;
	ort.env.wasm.wasmPaths = {
		"ort-wasm-simd-threaded.wasm": manifest.runtime.wasmUrl,
		"ort-wasm.wasm": manifest.runtime.wasmUrl,
	};
}

async function loadVocab(manifest) {
	if (!manifest.runtime.vocabUrl) {
		throw new Error("manifest.runtime.vocabUrl is required for the default adapter");
	}
	const response = await fetch(manifest.runtime.vocabUrl);
	if (!response.ok) throw new Error(`Failed to load vocab: ${response.status}`);
	const vocab = new Map();
	const lines = (await response.text()).split(/\r?\n/);
	lines.forEach((token, index) => {
		if (token) vocab.set(token, index);
	});
	return vocab;
}

async function loadLabels(manifest) {
	if (manifest.runtime.labelsUrl) {
		const response = await fetch(manifest.runtime.labelsUrl);
		if (!response.ok) throw new Error(`Failed to load labels: ${response.status}`);
		const payload = await response.json();
		return normalizeLabels(payload.id2label || payload.labels || {});
	}
	return normalizeLabels(manifest.id2label || manifest.labels || {});
}

export function normalizeLabels(labels) {
	if (Array.isArray(labels)) {
		return labels.map((label) => normalizeLabel(label));
	}
	const entries = Object.entries(labels)
		.map(([id, label]) => [Number(id), normalizeLabel(label)])
		.sort((a, b) => a[0] - b[0]);
	return entries.map(([, label]) => label);
}

// Idempotent: labels pass through it twice (when loaded and again in splitBio), so it
// must only rename the bare short forms, never "PERSON" -> "PERSONSON".
function normalizeLabel(label) {
	return String(label)
		.replace(/(^|-)PER$/, "$1PERSON")
		.replace(/(^|-)LOC$/, "$1LOCATION");
}

export function normalizeThresholds(thresholds) {
	const out = {};
	for (const [label, value] of Object.entries(thresholds)) {
		const normalized = normalizeLabel(label).replace(/^B-/, "").replace(/^I-/, "");
		const threshold = Number(value);
		if (Number.isFinite(threshold)) out[normalized] = threshold;
	}
	return out;
}

// The model was trained with the Hugging Face BERT tokenizer (BertNormalizer +
// BertPreTokenizer + WordPiece). encode() reproduces it exactly, so the browser
// feeds the model the same word pieces it was trained and measured on.
// test/veilstream-wordpiece-parity.test.ts checks this against that tokenizer's output.
const ASCII_PUNCTUATION = /[!-/:-@[-`{-~]/;
const UNICODE_PUNCTUATION = /\p{P}/u;
// Removed like the Hugging Face normalizer does (unassigned code points are kept and become [UNK]).
const OTHER_CATEGORY = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}]/u;
const WHITESPACE = /\s/u;
const COMBINING_MARK = /\p{Mn}/gu;
const MAX_WORD_CHARS = 100;

function isCjk(cp) {
	return (
		(cp >= 0x4e00 && cp <= 0x9fff) ||
		(cp >= 0x3400 && cp <= 0x4dbf) ||
		(cp >= 0x20000 && cp <= 0x2a6df) ||
		(cp >= 0x2a700 && cp <= 0x2b73f) ||
		(cp >= 0x2b740 && cp <= 0x2b81f) ||
		(cp >= 0x2b820 && cp <= 0x2ceaf) ||
		(cp >= 0xf900 && cp <= 0xfaff) ||
		(cp >= 0x2f800 && cp <= 0x2fa1f)
	);
}

function isControl(ch) {
	return ch !== "\t" && ch !== "\n" && ch !== "\r" && OTHER_CATEGORY.test(ch);
}

// Words of normalized characters; every character keeps the [start, end) of the
// original character it came from, in UTF-16 units of `text`.
export function basicTokenize(text, lowercase) {
	const words = [];
	let word = [];
	const flush = () => {
		if (word.length) words.push(word);
		word = [];
	};
	let index = 0;
	for (const ch of text) {
		const start = index;
		const end = index + ch.length;
		index = end;
		const cp = ch.codePointAt(0);
		if (cp === 0 || cp === 0xfffd || isControl(ch)) continue;
		if (WHITESPACE.test(ch)) {
			flush();
			continue;
		}
		let normalized = ch;
		if (lowercase) {
			normalized = [...normalized.normalize("NFD").replace(COMBINING_MARK, "")]
				.map((c) => c.toLowerCase())
				.join("");
		}
		const cjk = isCjk(cp);
		for (const nc of normalized) {
			if (WHITESPACE.test(nc)) {
				flush();
			} else if (cjk || ASCII_PUNCTUATION.test(nc) || UNICODE_PUNCTUATION.test(nc)) {
				flush();
				words.push([{ ch: nc, start, end }]);
			} else {
				word.push({ ch: nc, start, end });
			}
		}
	}
	flush();
	return words;
}

function wordPiece(chars, vocab) {
	const whole = { token: "[UNK]", start: chars[0].start, end: chars[chars.length - 1].end };
	if (chars.length > MAX_WORD_CHARS) return [whole];
	const pieces = [];
	let cursor = 0;
	while (cursor < chars.length) {
		let end = chars.length;
		let match = null;
		while (end > cursor) {
			const sub = chars
				.slice(cursor, end)
				.map((c) => c.ch)
				.join("");
			const token = cursor === 0 ? sub : `##${sub}`;
			if (vocab.has(token)) {
				match = { token, start: chars[cursor].start, end: chars[end - 1].end, next: end };
				break;
			}
			end--;
		}
		if (!match) return [whole];
		pieces.push(match);
		cursor = match.next;
	}
	return pieces;
}

// The first window only: the tokenizer's view of text truncated to maxLength tokens.
export function encode(text, vocab, options) {
	return encodeWindow(encodePieces(text, vocab, options.lowercase), 0, vocab, options.maxLength);
}

function encodePieces(text, vocab, lowercase) {
	const pieces = [];
	basicTokenize(text, lowercase).forEach((chars, wordId) => {
		for (const piece of wordPiece(chars, vocab)) {
			pieces.push({ token: piece.token, start: piece.start, end: piece.end, wordId });
		}
	});
	return pieces;
}

// [CLS] + up to maxLength - 2 pieces from start + [SEP], padded to maxLength.
function encodeWindow(pieces, start, vocab, maxLength) {
	const window = pieces.slice(start, start + maxLength - 2);
	const tokens = ["[CLS]", ...window.map((piece) => piece.token), "[SEP]"];
	const offsets = [[0, 0], ...window.map((piece) => [piece.start, piece.end]), [0, 0]];
	const wordIds = [null, ...window.map((piece) => piece.wordId), null];

	const padId = vocab.get("[PAD]") ?? 0;
	const inputIds = tokens.map((token) => vocab.get(token) ?? vocab.get("[UNK]") ?? 100);
	const attentionMask = inputIds.map(() => 1);
	const tokenTypeIds = inputIds.map(() => 0);

	while (inputIds.length < maxLength) {
		inputIds.push(padId);
		attentionMask.push(0);
		tokenTypeIds.push(0);
		offsets.push([0, 0]);
		wordIds.push(null);
	}

	return { inputIds, attentionMask, tokenTypeIds, offsets, wordIds };
}

// Text longer than one window is read in windows of maxLength tokens that overlap by
// windowOverlap word pieces. Each piece keeps the logits of the window where it sits
// farthest from a cut edge, then the whole text is decoded once. model_logits() in
// scripts/veilstream/eval_ner_model.py reads text the same way.
export async function detectInWindows(text, vocab, run, options) {
	const pieces = encodePieces(text, vocab, options.lowercase);
	const width = options.maxLength - 2;
	const starts = windowStarts(pieces.length, width, options.windowOverlap);
	const windows = [];
	for (const start of starts) {
		windows.push(await run(encodeWindow(pieces, start, vocab, options.maxLength)));
	}
	const logits = mergeWindowLogits(windows, starts, width, pieces.length);
	const offsets = [[0, 0], ...pieces.map((piece) => [piece.start, piece.end]), [0, 0]];
	const wordIds = [null, ...pieces.map((piece) => piece.wordId), null];
	return decodeSpans(
		text,
		logits,
		offsets,
		options.labels,
		options.thresholds,
		wordIds,
		options.outsideLogitBias,
	);
}

export function windowStarts(count, width, overlap) {
	if (count <= width) return [0];
	const stride = Math.max(1, width - overlap);
	const starts = [];
	for (let start = 0; start + width < count; start += stride) starts.push(start);
	starts.push(count - width);
	return starts;
}

// windows[k] holds logits for [CLS] + pieces starting at starts[k] (+ [SEP] and padding).
// Returns logits for [CLS] + all count pieces + [SEP]; the special-token rows stay zero.
export function mergeWindowLogits(windows, starts, width, count) {
	const labelCount = windows[0].dims[2];
	const data = new Float32Array((count + 2) * labelCount);
	for (let index = 0; index < count; index++) {
		const k = bestWindow(index, starts, width, count);
		const from = (index - starts[k] + 1) * labelCount;
		for (let label = 0; label < labelCount; label++) {
			data[(index + 1) * labelCount + label] = windows[k].data[from + label];
		}
	}
	return { dims: [1, count + 2, labelCount], data };
}

// The window where piece index is farthest from a cut edge (the text's own ends are not
// cuts); ties go to the earlier window.
function bestWindow(index, starts, width, count) {
	let best = 0;
	let bestDistance = -1;
	starts.forEach((start, k) => {
		if (index < start || index >= start + width) return;
		const left = start > 0 ? index - start : count;
		const right = start + width < count ? start + width - 1 - index : count;
		const distance = Math.min(left, right);
		if (distance > bestDistance) {
			best = k;
			bestDistance = distance;
		}
	});
	return best;
}

function tensor(ort, values, dims) {
	if (typeof BigInt64Array !== "undefined") {
		return new ort.Tensor("int64", BigInt64Array.from(values.map((value) => BigInt(value))), dims);
	}
	return new ort.Tensor("int32", Int32Array.from(values), dims);
}

// Decodes whole words when wordIds are given: a word takes its first word piece's
// label and confidence and spans all its pieces, as word_level_predictions() does in
// scripts/veilstream/eval_ner_model.py. Without wordIds every token is its own unit.
// outsideLogitBias lowers the "O" logit before the label is chosen (and in the confidence),
// so a word the model is unsure about is redacted: more recall for more redaction.
export function decodeSpans(text, logits, offsets, labels, thresholds, wordIds, outsideLogitBias = 0) {
	const dims = logits.dims;
	const sequenceLength = dims[1];
	const labelCount = dims[2];
	const bias = [];
	for (let labelIndex = 0; labelIndex < labelCount; labelIndex++) {
		bias.push((labels[labelIndex] || "O") === "O" ? outsideLogitBias : 0);
	}
	const units = [];
	for (let tokenIndex = 0; tokenIndex < sequenceLength; tokenIndex++) {
		const [start, end] = offsets[tokenIndex] || [0, 0];
		if (start === end) continue;
		const wordId = wordIds ? (wordIds[tokenIndex] ?? null) : null;
		const previous = units[units.length - 1];
		if (wordId !== null && previous && previous.wordId === wordId) {
			previous.end = end;
			continue;
		}
		let best = 0;
		let bestScore = Number.NEGATIVE_INFINITY;
		for (let labelIndex = 0; labelIndex < labelCount; labelIndex++) {
			const score = logits.data[tokenIndex * labelCount + labelIndex] - bias[labelIndex];
			if (score > bestScore) {
				best = labelIndex;
				bestScore = score;
			}
		}
		const label = labels[best] || "O";
		const confidence = softmaxConfidence(logits.data, tokenIndex, labelCount, best, bias);
		units.push({ start, end, label, confidence, wordId });
	}

	const spans = [];
	let active = null;
	for (const { start, end, label, confidence } of units) {
		if (label === "O") {
			if (active) spans.push(finalizeSpan(active));
			active = null;
			continue;
		}
		const [prefix, entityLabel] = splitBio(label);
		const threshold = thresholds[entityLabel] ?? 0;
		if (confidence < threshold) {
			if (active) spans.push(finalizeSpan(active));
			active = null;
			continue;
		}
		if (prefix === "B" || !active || active.label !== entityLabel) {
			if (active) spans.push(finalizeSpan(active));
			active = { start, end, label: entityLabel, tokenConfidences: [confidence] };
		} else {
			active.end = end;
			active.tokenConfidences.push(confidence);
		}
	}
	if (active) spans.push(finalizeSpan(active));
	return spans
		.map((span) => trimSpan(text, span))
		.filter((span) => span !== null && text.slice(span.start, span.end).trim().length > 0);
}

// Drops a trailing possessive ('s, ’s or a bare apostrophe) and non-alphanumeric edges, as
// trim_entity_edges does in scripts/veilstream/eval_ner_model.py.
const POSSESSIVE_SUFFIX = /(?:['’][sS]|['’])$/;
const LEADING_NON_ALNUM = /^[^\p{L}\p{N}]+/u;
const TRAILING_NON_ALNUM = /[^\p{L}\p{N}]+$/u;

function trimSpan(text, span) {
	let { start, end } = span;
	const suffix = POSSESSIVE_SUFFIX.exec(text.slice(start, end));
	if (suffix) end = start + suffix.index;
	const lead = LEADING_NON_ALNUM.exec(text.slice(start, end));
	if (lead) start += lead[0].length;
	const trail = TRAILING_NON_ALNUM.exec(text.slice(start, end));
	if (trail) end -= trail[0].length;
	return end > start ? { ...span, start, end } : null;
}

function softmaxConfidence(data, tokenIndex, labelCount, bestIndex, bias) {
	let max = Number.NEGATIVE_INFINITY;
	const offset = tokenIndex * labelCount;
	for (let labelIndex = 0; labelIndex < labelCount; labelIndex++) {
		max = Math.max(max, data[offset + labelIndex] - bias[labelIndex]);
	}
	let denominator = 0;
	for (let labelIndex = 0; labelIndex < labelCount; labelIndex++) {
		denominator += Math.exp(data[offset + labelIndex] - bias[labelIndex] - max);
	}
	return Math.exp(data[offset + bestIndex] - bias[bestIndex] - max) / denominator;
}

function finalizeSpan(span) {
	const confidences = span.tokenConfidences || [];
	const confidence = confidences.length
		? confidences.reduce((sum, value) => sum + value, 0) / confidences.length
		: undefined;
	const { tokenConfidences, ...out } = span;
	if (confidence !== undefined) out.confidence = confidence;
	return out;
}

function splitBio(label) {
	const index = label.indexOf("-");
	if (index === -1) return ["B", normalizeLabel(label)];
	return [label.slice(0, index), normalizeLabel(label.slice(index + 1))];
}
