#!/usr/bin/env python3
"""Write the golden fixture that keeps the browser tokenizer identical to training.

VeilStream models are trained and scored with the Hugging Face BERT (uncased)
tokenizer. The browser adapter (model-artifacts/ort-token-classification-adapter.js)
re-implements it in JavaScript; test/veilstream-wordpiece-parity.test.ts compares the
two on the strings below. Offsets are written in UTF-16 units, as JavaScript counts.

Usage: build_wordpiece_golden.py TOKENIZER_DIR [OUTPUT]
  TOKENIZER_DIR: a folder with the model's tokenizer.json (BERT uncased WordPiece).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

CASES = [
    "Dear Jason Smith, your order from Acme Logistics shipped to Denver.",
    "SIGNED: ANN COHEN, Esq.",
    "Ask Mr. Jennifer Garner or Dr Janice Smith.",
    "Contact: nina.patel@example.com or +1 (415) 555-0134.",
    "Visit https://www.example.org/path?q=1&x=2#frag today!",
    "O'Brien and Hardee's met at McDonald's in St. John's.",
    "The U.S. Geological Survey (USGS) and the WWF signed it.",
    "She moved from São Paulo to Zürich, then to Kraków and Montréal.",
    "İstanbul, Ærøskøbing and Œuvre: naïve café façade.",
    "Ελληνικά ονόματα: Νίκος Παπαδόπουλος από την Αθήνα.",
    "Москва и Санкт-Петербург — города России.",
    "東京都の田中太郎さんと北京市的李明。",
    "한국어 이름 김민준, 서울특별시.",
    "Emoji test 😀 with family 👨‍👩‍👧 and flag 🇨🇦 between words.",
    "Tabs\tand\nnewlines\r\nand  double  spaces.",
    "Zero\u200bwidth\u200djoiners and soft\u00adhyphen.",
    "Bell\u0007and vertical\u000btab and form\u000cfeed and NEL\u0085here.",
    "Private use \ue000 char and BOM\ufeff here.",
    "Unassigned \u0378 code point.",
    "Math 3.14 + 2.71 = 5.85; 1,000,000 € or $5 < 6 > 4 ^ ~ | ` _ =.",
    "Quotes “curly” ‘single’ «guillemets» and – dashes — too…",
    "Fullwidth ＡＢＣ and ﬁ ligature and ① circled.",
    "Arabic: محمد بن سلمان في الرياض.",
    "Hindi: नरेंद्र मोदी नई दिल्ली में।",
    "Thai: กรุงเทพมหานคร ประเทศไทย",
    "Combining e\u0301 vs é and n\u0303 vs ñ.",
    "ALLCAPS NAME: JOHN-PAUL DE LA CRUZ-MÜLLER.",
    "Hyphenated Jean-Luc Picard and well-known semi-colon;stuff.",
    "Accounts: ID#4421-AB, ref:XZ/77, path C:\\Users\\nina\\file.txt.",
    "supercalifragilisticexpialidocious" * 4,
    "x" * 101 + " short",
    "Repeated punctuation!!! ??? ... --- ***",
    "",
    "   ",
    "\u00a0Leading nbsp and trailing\u2003em space\u3000ideographic.",
    "Name: Siobhán Ní Bhriain, Gdańsk; Đorđe Đoković, Beograd.",
    "Numbers ①②③ and ½ ¾ and superscript x² and Roman Ⅻ.",
    "Café-Restaurant L'Été & Co. (Ltd.) — Paris 75008, France.",
]


def utf16_index(text: str, codepoint_index: int) -> int:
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in text[:codepoint_index])


def main() -> None:
    from transformers import AutoTokenizer

    tokenizer_dir = sys.argv[1]
    output = Path(sys.argv[2] if len(sys.argv) > 2 else "test/fixtures/veilstream-wordpiece-golden.json")
    tokenizer = AutoTokenizer.from_pretrained(tokenizer_dir)
    vocab = tokenizer.get_vocab()
    cases, used = [], {"[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]"}
    for text in CASES:
        enc = tokenizer(text, return_offsets_mapping=True, truncation=True, max_length=160)
        tokens = tokenizer.convert_ids_to_tokens(enc["input_ids"])
        used.update(tokens)
        offsets = [[utf16_index(text, a), utf16_index(text, b)] for a, b in enc["offset_mapping"]]
        cases.append({"text": text, "tokens": tokens, "ids": enc["input_ids"], "offsets": offsets})
    payload = {
        "about": "Hugging Face BERT uncased tokenizer output; regenerate with scripts/veilstream/build_wordpiece_golden.py",
        "maxLength": 160,
        "vocab": {token: vocab[token] for token in sorted(used)},
        "cases": cases,
    }
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {output}: {len(cases)} cases, {len(payload['vocab'])} vocab entries")


if __name__ == "__main__":
    main()
