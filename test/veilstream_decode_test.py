"""Word-level decoding in scripts/veilstream/eval_ner_model.py.

Run in the VeilStream model environment (eval_ner_model needs onnxruntime and numpy<2):
  python -m unittest discover -s test -p 'veilstream_decode_test.py'
"""

from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "veilstream"))

import eval_ner_model as model  # noqa: E402

ID2LABEL = dict(enumerate(["O", "B-PER", "I-PER", "B-LOC", "I-LOC", "B-ORG", "I-ORG"]))
TEXT = "Hardee's cafe"
# [CLS] hard ##ee ' s cafe [SEP]
OFFSETS = [[0, 0], [0, 4], [4, 6], [6, 7], [7, 8], [9, 13], [0, 0]]
WORD_IDS = [None, 0, 0, 1, 2, 3, None]


class Encoded(dict):
    """The parts of a transformers BatchEncoding that decode_entities reads."""

    def __init__(self, word_ids):
        super().__init__(offset_mapping=np.array([OFFSETS]))
        self._word_ids = word_ids

    def word_ids(self, batch_index: int = 0):
        return self._word_ids


class PlainEncoded(dict):
    def __init__(self):
        super().__init__(offset_mapping=np.array([OFFSETS]))


def logits(best, confidence=0.9):
    rows = []
    for label in best:
        row = [math.log((1 - confidence) / 6)] * 7
        row[label] = math.log(confidence)
        rows.append(row)
    return np.array([rows])


# "hard" says B-ORG, "##ee" flips to B-LOC mid-word.
FLIPPED = logits([0, 5, 3, 0, 0, 0, 0])


def spans(entities):
    return [(e["label"], e["text"]) for e in entities]


class WordLevelDecodingTest(unittest.TestCase):
    def test_a_word_takes_its_first_pieces_label_and_covers_all_pieces(self):
        entities = model.decode_entities(TEXT, Encoded(WORD_IDS), FLIPPED, ID2LABEL, {})
        self.assertEqual(spans(entities), [("ORG", "Hardee")])

    def test_without_word_ids_every_piece_is_decoded_on_its_own(self):
        entities = model.decode_entities(TEXT, PlainEncoded(), FLIPPED, ID2LABEL, {})
        self.assertEqual(spans(entities), [("ORG", "Hard"), ("LOCATION", "ee")])

    def test_the_cutoff_applies_to_the_first_piece(self):
        weak = logits([0, 5, 6, 0, 0, 0, 0], confidence=0.6)
        self.assertEqual(model.decode_entities(TEXT, Encoded(WORD_IDS), weak, ID2LABEL, {"ORG": 0.7}), [])


class EdgeTrimTest(unittest.TestCase):
    def test_spans_stop_before_a_possessive_and_at_letters_or_digits(self):
        text = "Ask Lumina Credit's desk, (Acme) or Jones' team; 's"
        found = []
        for surface in ("Lumina Credit's", "(Acme)", "Jones'"):
            start = text.index(surface)
            found.append({"label": "ORG", "start": start, "end": start + len(surface)})
        found.append({"label": "ORG", "start": len(text) - 2, "end": len(text)})
        trimmed = [model.trim_entity_edges(text, e) for e in found]
        self.assertEqual([t["text"] if t else None for t in trimmed], ["Lumina Credit", "Acme", "Jones", None])


class WindowTest(unittest.TestCase):
    """Mirrors test/veilstream-windows.test.ts: browser and Python place windows identically."""

    def test_window_starts_cover_the_text_and_end_flush_with_it(self):
        self.assertEqual(model.window_starts(0, 158, 32), [0])
        self.assertEqual(model.window_starts(158, 158, 32), [0])
        self.assertEqual(model.window_starts(159, 158, 32), [0, 1])
        self.assertEqual(model.window_starts(300, 158, 32), [0, 126, 142])
        self.assertEqual(model.window_starts(500, 158, 32), [0, 126, 252, 342])

    def test_each_piece_keeps_the_window_where_it_is_farthest_from_a_cut(self):
        tokenizer = FakeTokenizer(300)
        session = WindowEchoSession()
        encoded, logits = model.model_logits(session, {"input_ids", "attention_mask"}, tokenizer, "x", 160)
        self.assertEqual(logits.shape, (1, 302, 2))
        # column 1 echoes the input id, so piece i (id i + 1) must sit on row i + 1
        self.assertEqual(logits[0, 1:-1, 1].tolist(), list(range(1, 301)))
        window_of = {piece: int(logits[0, piece + 1, 0]) for piece in (100, 140, 150, 299)}
        self.assertEqual(window_of, {100: 0, 140: 0, 150: 126, 299: 142})
        self.assertEqual(session.windows, [0, 126, 142])
        self.assertTrue(all(width == 160 for width in session.widths))

    def test_a_name_after_the_first_window_is_still_found(self):
        text = "filler " * 300 + "zed filler"
        tokenizer = FakeTokenizer.for_words(text)
        zed = text.split().index("zed") + 1
        session = MarkIdSession(zed)
        encoded, logits = model.model_logits(session, {"input_ids"}, tokenizer, text, 160)
        entities = model.decode_entities(text, encoded, logits, ID2LABEL, {})
        self.assertEqual(spans(entities), [("PERSON", "zed")])


class FakeTokenizer:
    """One piece per word; piece i has id i + 1 so tests can see where each piece landed."""

    def __init__(self, count, offsets=None):
        self.count = count
        self.offsets = offsets or [[i, i + 1] for i in range(count)]

    @classmethod
    def for_words(cls, text):
        import re

        offsets = [[m.start(), m.end()] for m in re.finditer(r"\S+", text)]
        return cls(len(offsets), offsets)

    def __call__(self, text, **kwargs):
        ids = [101] + list(range(1, self.count + 1)) + [102]
        return WordIdsEncoding(
            input_ids=np.array([ids]),
            offset_mapping=np.array([[[0, 0]] + self.offsets + [[0, 0]]]),
        )


class WordIdsEncoding(dict):
    def word_ids(self, batch_index=0):
        count = len(self["input_ids"][batch_index])
        return [None] + list(range(count - 2)) + [None]


class WindowEchoSession:
    """Column 0 = the window's first piece index, column 1 = the token's own id."""

    def __init__(self):
        self.windows, self.widths = [], []

    def run(self, _outputs, feeds):
        ids = feeds["input_ids"][0]
        self.windows.append(int(ids[1]) - 1)
        self.widths.append(len(ids))
        return [np.array([[[float(ids[1] - 1), float(i)] for i in ids]])]


class MarkIdSession:
    """B-PER for one token id, O for everything else."""

    def __init__(self, marked):
        self.marked = marked

    def run(self, _outputs, feeds):
        ids = feeds["input_ids"][0]
        return [np.array([[[0, 5, 0, 0, 0, 0, 0] if i == self.marked else [5, 0, 0, 0, 0, 0, 0] for i in ids]], dtype=float)]


if __name__ == "__main__":
    unittest.main()
