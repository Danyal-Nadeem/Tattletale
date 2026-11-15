"""
Layer 2: Whitespace and Punctuation Variation Steganography.
Serves as an independent backup channel when L1 zero-width characters are stripped.
Modulates:
  - Space characters: Standard space ' ' (0) vs Non-Breaking Space '\u00A0' (1)
  - Sentence terminator spacing: Single space '. ' (0) vs Double space '.  ' (1)
  - Typographic quote styles: Straight '"' (0) vs Curly '“' / '”' (1)
"""

import re
from typing import Tuple
from src.core.bit_stream import repeat_to_length

NBSP = "\u00A0"
REGULAR_SPACE = " "


def embed_l2(text: str, bitstring: str) -> str:
    """
    Embeds bitstring into whitespace and punctuation features.
    Repeats the bitstream across all available candidate sites.
    """
    if not text or not bitstring:
        return text

    # We use space slots between words as our primary high-density carrier
    # Tokenize preserving newlines
    lines = text.split("\n")
    processed_lines = []
    bit_idx = 0
    bit_len = len(bitstring)

    for line in lines:
        if not line.strip():
            processed_lines.append(line)
            continue

        words = line.split(" ")
        if len(words) <= 1:
            processed_lines.append(line)
            continue

        line_out = []
        for i, word in enumerate(words):
            line_out.append(word)
            if i < len(words) - 1:
                bit = bitstring[bit_idx % bit_len]
                bit_idx += 1
                if bit == "1":
                    line_out.append(NBSP)
                else:
                    line_out.append(REGULAR_SPACE)

        processed_lines.append("".join(line_out))

    return "\n".join(processed_lines)


def extract_l2(text: str) -> str:
    """
    Blind extraction: scans text for whitespace modulation (NBSP vs regular space).
    Returns the extracted bitstring.
    If no NBSP characters are present, L2 is absent or stripped, returns "".
    """
    if not text or NBSP not in text:
        return ""

    bits = []
    for ch in text:
        if ch == NBSP:
            bits.append("1")
        elif ch == REGULAR_SPACE:
            bits.append("0")

    return "".join(bits)


def has_l2_fingerprint(text: str) -> bool:
    """Check if text contains L2 non-breaking space markers."""
    return NBSP in text


def normalize_l2(text: str) -> str:
    """Normalizes all whitespace to regular ASCII spaces (Adversarial attack simulation)."""
    return text.replace(NBSP, REGULAR_SPACE)
