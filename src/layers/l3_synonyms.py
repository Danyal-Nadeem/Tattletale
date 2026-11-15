"""
Layer 3: Semantic Synonym Substitution Steganography.
Swaps contextually interchangeable words to embed fingerprint bits.
Survives zero-width stripping, whitespace normalization, manual retyping,
and Tesseract OCR text extraction from printed or photographed documents.
"""

import re
from typing import Dict, List, Tuple, Optional

# Curated pair registry: (Word_for_0, Word_for_1)
SYNONYM_PAIRS = [
    ("begin", "start"),
    ("purchase", "buy"),
    ("utilize", "use"),
    ("essential", "vital"),
    ("enormous", "huge"),
    ("demonstrate", "show"),
    ("obtain", "get"),
    ("require", "need"),
    ("concept", "idea"),
    ("difficult", "hard"),
    ("rapid", "quick"),
    ("observe", "notice"),
    ("assist", "help"),
    ("complete", "finish"),
    ("accurate", "correct"),
    ("attempt", "try"),
    ("select", "choose"),
    ("frequently", "often"),
    ("construct", "build"),
    ("indicate", "signal"),
    ("sufficient", "enough"),
    ("objective", "goal"),
    ("method", "way"),
    ("portion", "part"),
    ("examine", "check"),
    ("alter", "change"),
    ("maintain", "keep"),
    ("terminate", "end"),
    ("possess", "have"),
    ("proceed", "continue"),
    ("inquire", "ask"),
    ("initial", "first"),
    ("entire", "whole"),
    ("crucial", "critical"),
    ("protect", "shield"),
    ("leaked", "disclosed"),
]

# Build fast lookup tables
WORD_TO_PAIR_IDX: Dict[str, Tuple[int, str]] = {}
for idx, (w0, w1) in enumerate(SYNONYM_PAIRS):
    WORD_TO_PAIR_IDX[w0.lower()] = (idx, "0")
    WORD_TO_PAIR_IDX[w1.lower()] = (idx, "1")

SYNONYM_DICTIONARY = SYNONYM_PAIRS


def match_case(template: str, replacement: str) -> str:
    """Matches the casing (title, upper, lower) of template word onto replacement."""
    if template.isupper():
        return replacement.upper()
    if template.istitle():
        return replacement.capitalize()
    return replacement.lower()


def embed_l3(text: str, bitstring: str) -> str:
    """
    Substitutes synonym pairs based on the bitstream.
    Bit '0' selects pair[0], bit '1' selects pair[1].
    Repeats bitstring across available synonym sites in the text.
    """
    if not text or not bitstring:
        return text

    bit_idx = 0
    bit_len = len(bitstring)

    def replace_token(match: re.Match) -> str:
        nonlocal bit_idx
        word = match.group(0)
        word_clean = word.lower()

        if word_clean in WORD_TO_PAIR_IDX:
            pair_idx, current_bit = WORD_TO_PAIR_IDX[word_clean]
            target_bit = bitstring[bit_idx % bit_len]
            bit_idx += 1

            target_word = SYNONYM_PAIRS[pair_idx][0 if target_bit == "0" else 1]
            return match_case(word, target_word)

        return word

    # Pattern matches words preserving punctuation around them
    pattern = re.compile(r"\b[A-Za-z]+\b")
    return pattern.sub(replace_token, text)


def extract_l3(text: str) -> str:
    """
    Scans text for synonym occurrences and reconstructs the bitstream.
    Bit '0' for first variant, bit '1' for second variant.
    """
    if not text:
        return ""

    tokens = re.findall(r"\b[A-Za-z]+\b", text)
    bits = []

    for token in tokens:
        word_clean = token.lower()
        if word_clean in WORD_TO_PAIR_IDX:
            _, bit = WORD_TO_PAIR_IDX[word_clean]
            bits.append(bit)

    return "".join(bits)


def count_l3_capacity(text: str) -> int:
    """Count how many bits can be embedded in text using L3 synonyms."""
    tokens = re.findall(r"\b[A-Za-z]+\b", text)
    return sum(1 for t in tokens if t.lower() in WORD_TO_PAIR_IDX)
