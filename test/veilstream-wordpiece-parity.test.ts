import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { encode } from "../packages/veilstream-browser/model-artifacts/ort-token-classification-adapter.js";

// Expected output of the Hugging Face BERT uncased tokenizer the models are trained with.
// Regenerate with scripts/veilstream/build_wordpiece_golden.py.
const golden = JSON.parse(
	readFileSync(
		new URL("./fixtures/veilstream-wordpiece-golden.json", import.meta.url),
		"utf8",
	),
) as {
	maxLength: number;
	vocab: Record<string, number>;
	cases: {
		text: string;
		tokens: string[];
		ids: number[];
		offsets: [number, number][];
	}[];
};
const vocab = new Map(Object.entries(golden.vocab));
const idToToken = new Map([...vocab].map(([token, id]) => [id, token]));

for (const expected of golden.cases) {
	test(`browser tokenizer matches the training tokenizer: ${JSON.stringify(expected.text.slice(0, 48))}`, () => {
		const encoded = encode(expected.text, vocab, {
			maxLength: golden.maxLength,
			lowercase: true,
		});
		const used = expected.ids.length;
		assert.deepEqual(
			encoded.inputIds.slice(0, used).map((id: number) => idToToken.get(id)),
			expected.tokens,
			"word pieces",
		);
		assert.deepEqual(
			encoded.offsets.slice(0, used),
			expected.offsets,
			"offsets into the original text",
		);
		assert.ok(
			encoded.inputIds
				.slice(used)
				.every((id: number) => id === vocab.get("[PAD]")),
			"the rest is padding",
		);
	});
}

test("pieces of one word share a word id and special tokens have none", () => {
	const encoded = encode("Hardee's cafe", vocab, {
		maxLength: 16,
		lowercase: true,
	});
	const tokens = encoded.inputIds.map((id: number) => idToToken.get(id));
	assert.deepEqual(tokens.slice(0, 8), [
		"[CLS]",
		"hard",
		"##ee",
		"'",
		"s",
		"cafe",
		"[SEP]",
		"[PAD]",
	]);
	assert.deepEqual(encoded.wordIds.slice(0, 8), [
		null,
		0,
		0,
		1,
		2,
		3,
		null,
		null,
	]);
});
