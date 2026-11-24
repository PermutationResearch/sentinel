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


if __name__ == "__main__":
    unittest.main()
