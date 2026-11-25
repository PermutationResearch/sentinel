import assert from "node:assert/strict";
import test from "node:test";
import {
	decodeSpans,
	normalizeLabels,
	normalizeThresholds,
} from "../packages/veilstream-browser/model-artifacts/ort-token-classification-adapter.js";

const LABELS = ["O", "B-PER", "I-PER", "B-LOC", "I-LOC", "B-ORG", "I-ORG"];
const text = "Hardee's cafe";
// [CLS] hard ##ee ' s cafe [SEP]
const offsets: [number, number][] = [
	[0, 0],
	[0, 4],
	[4, 6],
	[6, 7],
	[7, 8],
	[9, 13],
	[0, 0],
];
const wordIds = [null, 0, 0, 1, 2, 3, null];

function logits(best: number[], confidence = 0.9) {
	const data: number[] = [];
	for (const label of best) {
		const row = LABELS.map(() =>
			Math.log((1 - confidence) / (LABELS.length - 1)),
		);
		row[label] = Math.log(confidence);
		data.push(...row);
	}
	return { dims: [1, best.length, LABELS.length], data };
}

// "hard" says B-ORG, "##ee" flips to B-LOC mid-word.
const flipped = logits([0, 5, 3, 0, 0, 0, 0]);

test("a word takes its first piece's label and covers all its pieces", () => {
	const spans = decodeSpans(text, flipped, offsets, LABELS, {}, wordIds);
	assert.deepEqual(
		spans.map((s) => [s.label, text.slice(s.start, s.end)]),
		[["ORG", "Hardee"]],
	);
});

test("without word ids every word piece is decoded on its own", () => {
	const spans = decodeSpans(text, flipped, offsets, LABELS, {});
	assert.deepEqual(
		spans.map((s) => [s.label, text.slice(s.start, s.end)]),
		[
			["ORG", "Hard"],
			["LOCATION", "ee"],
		],
	);
});

test("labels loaded from the model come out as PERSON, LOCATION and ORG", () => {
	// createDetector normalizes the model's labels once when loading them; decoding must not rename them again.
	const loaded = normalizeLabels({
		"0": "O",
		"1": "B-PER",
		"2": "I-PER",
		"3": "B-LOC",
		"4": "I-LOC",
		"5": "B-ORG",
		"6": "I-ORG",
	});
	const thresholds = normalizeThresholds({ PER: 0.5, LOCATION: 0.5, ORG: 0.5 });
	const people = decodeSpans(
		text,
		logits([0, 1, 2, 0, 0, 3, 0]),
		offsets,
		loaded,
		thresholds,
		wordIds,
	);
	assert.deepEqual(
		people.map((s) => [s.label, text.slice(s.start, s.end)]),
		[
			["PERSON", "Hardee"],
			["LOCATION", "cafe"],
		],
	);
	assert.deepEqual(thresholds, { PERSON: 0.5, LOCATION: 0.5, ORG: 0.5 });
});

test("the cutoff applies to the word's first piece", () => {
	const spans = decodeSpans(
		text,
		logits([0, 5, 6, 0, 0, 0, 0], 0.6),
		offsets,
		LABELS,
		{ ORG: 0.7 },
		wordIds,
	);
	assert.deepEqual(spans, []);
});

test("spans stop before a possessive and at letters or digits", () => {
	const sample = "Ask Lumina Credit's desk, (Acme) or Jones' team; 's";
	const at = (s: string) =>
		[sample.indexOf(s), sample.indexOf(s) + s.length] as [number, number];
	// One unit per predicted span; the model carried each entity over its punctuation.
	const units = [
		at("Lumina Credit's"),
		at("(Acme)"),
		at("Jones'"),
		[sample.length - 2, sample.length] as [number, number],
	];
	const trimmed = decodeSpans(
		sample,
		logits(units.map(() => 5)),
		units,
		LABELS,
		{},
	);
	assert.deepEqual(
		trimmed.map((s) => sample.slice(s.start, s.end)),
		["Lumina Credit", "Acme", "Jones"],
	);
});

// One row per piece, from explicit probabilities over LABELS.
function probabilities(rows: number[][]) {
	return {
		dims: [1, rows.length, LABELS.length],
		data: rows.flatMap((row) => row.map(Math.log)),
	};
}

// "hard" (both pieces) leans O 0.50 over B-ORG 0.44; every other piece is clearly O.
const unsure = probabilities([
	[0.94, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01],
	[0.5, 0.01, 0.01, 0.01, 0.01, 0.44, 0.02],
	[0.5, 0.01, 0.01, 0.01, 0.01, 0.44, 0.02],
	[0.94, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01],
	[0.94, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01],
	[0.94, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01],
	[0.94, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01],
]);

test("outsideLogitBias turns a word the model narrowly calls O into an entity", () => {
	assert.deepEqual(decodeSpans(text, unsure, offsets, LABELS, {}, wordIds), []);
	const spans = decodeSpans(text, unsure, offsets, LABELS, {}, wordIds, 1);
	assert.deepEqual(
		spans.map((s) => [text.slice(s.start, s.end), s.label]),
		[["Hardee", "ORG"]],
	);
});

test("with outsideLogitBias, a span's confidence is the biased probability", () => {
	// B-ORG is 0.44 unbiased; after lowering O by 1 it is 0.44 / (0.5/e + 0.44 + 0.06) ~ 0.65.
	const spans = decodeSpans(text, unsure, offsets, LABELS, { ORG: 0.6 }, wordIds, 1);
	assert.equal(spans.length, 1, "the biased confidence clears a 0.6 cutoff");
	assert.ok(spans[0].confidence !== undefined && spans[0].confidence > 0.6);
});
