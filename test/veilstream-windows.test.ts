import assert from "node:assert/strict";
import test from "node:test";
import {
	detectInWindows,
	type Encoded,
	mergeWindowLogits,
	normalizeLabels,
	windowStarts,
} from "../packages/veilstream-browser/model-artifacts/ort-token-classification-adapter.js";

// Mirrors WindowTest in test/veilstream_decode_test.py: the browser and the Python eval
// must place windows identically.
test("window starts cover the text and end flush with it", () => {
	assert.deepEqual(windowStarts(0, 158, 32), [0]);
	assert.deepEqual(windowStarts(158, 158, 32), [0]);
	assert.deepEqual(windowStarts(159, 158, 32), [0, 1]);
	assert.deepEqual(windowStarts(300, 158, 32), [0, 126, 142]);
	assert.deepEqual(windowStarts(500, 158, 32), [0, 126, 252, 342]);
});

test("each piece keeps the logits of the window where it is farthest from a cut", () => {
	const count = 300;
	const width = 158;
	const starts = windowStarts(count, width, 32);
	// Window k's row j: column 0 = k, column 1 = the piece index it holds.
	const windows = starts.map((start, k) => {
		const data: number[] = [];
		for (let row = 0; row < width + 2; row++) data.push(k, start + row - 1);
		return { dims: [1, width + 2, 2], data };
	});
	const merged = mergeWindowLogits(windows, starts, width, count);
	assert.deepEqual(merged.dims, [1, count + 2, 2]);
	const windowOf = (piece: number) => merged.data[(piece + 1) * 2];
	for (let piece = 0; piece < count; piece++) {
		assert.equal(merged.data[(piece + 1) * 2 + 1], piece, `piece ${piece} misaligned`);
	}
	assert.equal(windowOf(100), 0);
	assert.equal(windowOf(140), 0);
	assert.equal(windowOf(150), 1);
	assert.equal(windowOf(299), 2);
});

const LABELS = ["O", "B-PER", "I-PER", "B-LOC", "I-LOC", "B-ORG", "I-ORG"];
const VOCAB = new Map([
	["[PAD]", 0],
	["[UNK]", 100],
	["[CLS]", 101],
	["[SEP]", 102],
	["filler", 1],
	["zed", 2],
]);

test("a name after the first window is still found", async () => {
	const text = `${"filler ".repeat(300)}zed filler`;
	const windows: Encoded[] = [];
	// A stand-in model: "zed" is B-PER, everything else O.
	const run = async (encoded: Encoded) => {
		windows.push(encoded);
		const data: number[] = [];
		for (const id of encoded.inputIds) {
			data.push(...LABELS.map((_, label) => ((id === 2 ? 1 : 0) === label ? 5 : 0)));
		}
		return { dims: [1, encoded.inputIds.length, LABELS.length], data };
	};
	const spans = await detectInWindows(text, VOCAB, run, {
		maxLength: 160,
		lowercase: true,
		windowOverlap: 32,
		labels: normalizeLabels(LABELS),
		thresholds: {},
	});
	const start = text.indexOf("zed");
	assert.deepEqual(
		spans.map(({ start, end, label }) => ({ start, end, label })),
		[{ start, end: start + 3, label: "PERSON" }],
	);
	assert.equal(windows.length, 3);
	assert.ok(windows.every((encoded) => encoded.inputIds.length === 160));
});
