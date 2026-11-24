"""Tests for scripts/veilstream/build_clean_sources_corpus.py.

Run: python3 -m unittest discover -s test -p 'veilstream_clean_sources_test.py'
(no pyarrow needed; these tests use in-memory documents only)
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "veilstream"))

import build_clean_sources_corpus as corpus  # noqa: E402


def spans(rows):
    return [[(e["label"], row["text"][e["start"] : e["end"]]) for e in row["entities"]] for row in rows]


class NamePartsTest(unittest.TestCase):
    def test_first_and_last_name_become_one_person(self):
        record = corpus.nemotron_document(
            "n1",
            "Dear Jason Smith, your order from Acme Logistics shipped to Denver.",
            "[{'start': 5, 'end': 10, 'text': 'Jason', 'label': 'first_name'},"
            " {'start': 11, 'end': 16, 'text': 'Smith', 'label': 'last_name'},"
            " {'start': 34, 'end': 48, 'text': 'Acme Logistics', 'label': 'company_name'},"
            " {'start': 60, 'end': 66, 'text': 'Denver', 'label': 'city'},"
            " {'start': 0, 'end': 4, 'text': 'Dear', 'label': 'occupation'}]",
        )
        rows = corpus.document_rows("nemotron-pii", "train", record, max_words=80)
        self.assertEqual(spans(rows), [[("PERSON", "Jason Smith"), ("ORG", "Acme Logistics"), ("LOCATION", "Denver")]])

    def test_name_parts_split_by_punctuation_stay_separate(self):
        text = "Smith, Jason"
        merged = corpus.merge_name_parts(
            text,
            [
                {"label": "PERSON", "start": 0, "end": 5, "text": "Smith", "part": True},
                {"label": "PERSON", "start": 7, "end": 12, "text": "Jason", "part": True},
            ],
        )
        self.assertEqual([m["text"] for m in merged], ["Smith", "Jason"])

    def test_mismatched_offsets_drop_the_document(self):
        with self.assertRaisesRegex(corpus.DropDocument, "offset_mismatch"):
            corpus.nemotron_document("n2", "Hello Ana", "[{'start': 0, 'end': 5, 'text': 'Ana', 'label': 'first_name'}]")

    def test_a_name_printed_in_capitals_keeps_the_document_and_its_text(self):
        record = corpus.nemotron_document("n3", "SIGNED: ANN COHEN", "[{'start': 8, 'end': 11, 'text': 'Ann', 'label': 'first_name'}, {'start': 12, 'end': 17, 'text': 'Cohen', 'label': 'last_name'}]")
        rows = corpus.document_rows("nemotron-pii", "train", record, max_words=80)
        self.assertEqual(spans(rows), [[("PERSON", "ANN COHEN")]])


class TitleTest(unittest.TestCase):
    def test_person_spans_start_after_a_title(self):
        record = corpus.gretel_pii_document("g4", "Ask Mr. Jennifer Garner or Dr Janice Smith.", '[{"entity": "Mr. Jennifer Garner", "types": ["name"]}, {"entity": "Dr Janice Smith", "types": ["name"]}]')
        rows = corpus.document_rows("gretel-pii", "train", record, max_words=80)
        self.assertEqual(spans(rows), [[("PERSON", "Jennifer Garner"), ("PERSON", "Janice Smith")]])

    def test_a_bare_title_or_a_name_like_drew_is_left_alone(self):
        text = "Drew met Ms Smith"
        kept = corpus.clean_entities(text, [{"label": "PERSON", "start": 0, "end": 4}, {"label": "PERSON", "start": 9, "end": 17}], allow_lowercase_person=False)
        self.assertEqual([e["text"] for e in kept], ["Drew", "Smith"])


class GretelLocateTest(unittest.TestCase):
    def test_every_occurrence_is_labelled_and_parts_inside_the_full_name_give_way(self):
        record = corpus.gretel_pii_document(
            "g1",
            "Urvashi Jaggi moved to Guernsey. Urvashi Jaggi now works at Bluefin Labs.",
            '[{"entity": "Urvashi Jaggi", "types": ["name"]}, {"entity": "Urvashi", "types": ["first_name"]},'
            ' {"entity": "Guernsey", "types": ["country"]}, {"entity": "Bluefin Labs", "types": ["company_name"]},'
            ' {"entity": "2015-07-26", "types": ["date_of_birth"]}]',
        )
        rows = corpus.document_rows("gretel-pii", "train", record, max_words=80)
        self.assertEqual(
            spans(rows),
            [[("PERSON", "Urvashi Jaggi"), ("LOCATION", "Guernsey"), ("PERSON", "Urvashi Jaggi"), ("ORG", "Bluefin Labs")]],
        )

    def test_entity_missing_from_text_drops_the_document(self):
        with self.assertRaisesRegex(corpus.DropDocument, "entity_not_found"):
            corpus.gretel_pii_document("g2", "No names here.", '[{"entity": "Nina Patel", "types": ["name"]}]')

    def test_match_is_whole_word_only(self):
        self.assertEqual(corpus.locate_all("Annabel met Ann.", "Ann"), [(12, 15)])


class CleaningTest(unittest.TestCase):
    def test_a_rejected_span_drops_the_whole_document(self):
        text = "Contact the bank about Nina Patel."
        entities = [
            {"label": "ORG", "start": 12, "end": 16},
            {"label": "PERSON", "start": 23, "end": 33},
        ]
        with self.assertRaisesRegex(corpus.DropDocument, "generic_term"):
            corpus.clean_entities(text, entities, allow_lowercase_person=False)

    def test_partial_overlap_drops_and_identical_span_with_two_labels_drops(self):
        text = "Jordan Peterson visited Jordan."
        with self.assertRaisesRegex(corpus.DropDocument, "overlapping_entities"):
            corpus.clean_entities(
                text,
                [{"label": "PERSON", "start": 0, "end": 15}, {"label": "ORG", "start": 7, "end": 23}],
                allow_lowercase_person=False,
            )
        with self.assertRaisesRegex(corpus.DropDocument, "conflicting_labels"):
            corpus.clean_entities(
                text,
                [{"label": "PERSON", "start": 24, "end": 30}, {"label": "LOCATION", "start": 24, "end": 30}],
                allow_lowercase_person=False,
            )

    def test_lowercase_names_are_kept_only_where_the_source_is_lowercase(self):
        text = "robert gottschalk founded panavision"
        entities = [{"label": "PERSON", "start": 0, "end": 17}]
        with self.assertRaisesRegex(corpus.DropDocument, "person_lowercase_phrase"):
            corpus.clean_entities(text, entities, allow_lowercase_person=False)
        kept = corpus.clean_entities(text, entities, allow_lowercase_person=True)
        self.assertEqual([e["text"] for e in kept], ["robert gottschalk"])


class MultiCoNERTest(unittest.TestCase):
    def test_coarse_groups_map_and_other_types_are_ignored(self):
        tokens = ["robert", "gottschalk", "founded", "panavision", "in", "los", "angeles", "after", "jaws"]
        tags = ["B-Artist", "I-Artist", "O", "B-PrivateCorp", "O", "B-HumanSettlement", "I-HumanSettlement", "O", "B-VisualWork"]
        record = corpus.multiconer_document("m1", tokens, tags)
        rows = corpus.document_rows("multiconer", "train", record, max_words=80)
        self.assertEqual(spans(rows), [[("PERSON", "robert gottschalk"), ("ORG", "panavision"), ("LOCATION", "los angeles")]])

    def test_an_inside_tag_of_another_type_starts_a_new_span(self):
        text, entities = corpus.spans_from_bio(["ann", "acme"], ["B-Artist", "I-PublicCorp"], corpus.MULTICONER_LABELS)
        self.assertEqual([(e["label"], e["text"]) for e in entities], [("PERSON", "ann"), ("ORG", "acme")])


class ChunkingTest(unittest.TestCase):
    def test_long_documents_are_cut_at_sentences_without_splitting_entities(self):
        sentence = "Nina Patel from Oslo met the team at Northwind Traders today."
        text = " ".join([sentence] * 12)
        entities = []
        for index in range(12):
            base = index * (len(sentence) + 1)
            entities += [
                {"label": "PERSON", "start": base, "end": base + 10, "text": "Nina Patel"},
                {"label": "LOCATION", "start": base + 16, "end": base + 20, "text": "Oslo"},
                {"label": "ORG", "start": base + 37, "end": base + 54, "text": "Northwind Traders"},
            ]
        chunks = corpus.chunk_document(text, entities, max_words=30)
        self.assertGreater(len(chunks), 1)
        for chunk_text, chunk_entities in chunks:
            self.assertLessEqual(len(corpus.tokenize_with_offsets(chunk_text)), 30)
            self.assertTrue(chunk_text.endswith("."), "cuts fall at sentence ends")
            for entity in chunk_entities:
                self.assertEqual(chunk_text[entity["start"] : entity["end"]], entity["text"])
        self.assertEqual(sum(len(e) for _, e in chunks), len(entities), "no entity lost at a cut")
        self.assertEqual(" ".join(c for c, _ in chunks), text)

    def test_window_grows_rather_than_cutting_through_a_long_entity(self):
        name = " ".join(["Alpha"] * 6)
        text = f"{name} spoke."
        chunks = corpus.chunk_document(text, [{"label": "ORG", "start": 0, "end": len(name), "text": name}], max_words=3)
        self.assertEqual([e["text"] for _, ents in chunks for e in ents], [name])


class BioRowTest(unittest.TestCase):
    def test_exact_rows_become_aligned_bio_rows(self):
        record = corpus.gretel_pii_document("g3", "Nina Patel lives in Oslo.", '[{"entity": "Nina Patel", "types": ["name"]}, {"entity": "Oslo", "types": ["city"]}]')
        row = corpus.document_rows("gretel-pii", "train", record, max_words=80)[0]
        bio = corpus.bio_row(row)
        self.assertEqual(list(zip(bio["tokens"], bio["labels"])), [
            ("Nina", "B-PER"), ("Patel", "I-PER"), ("lives", "O"), ("in", "O"), ("Oslo", "B-LOC"), (".", "O"),
        ])


if __name__ == "__main__":
    unittest.main()
