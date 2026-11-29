"""
Text Adversarial Attacks: Simulates leakers sanitizing or cropping documents.
"""

import re
import random
from src.layers.l1_zerowidth import strip_l1
from src.layers.l2_whitespace import normalize_l2


def strip_zero_width(text: str) -> str:
    """Attack 1: Strips all hidden zero-width Unicode characters (disables L1)."""
    return strip_l1(text)


def normalize_whitespace(text: str) -> str:
    """Attack 2: Normalizes non-breaking spaces and collapses spacing (disables L2)."""
    text_clean = normalize_l2(text)
    # Standardize straight quotes and collapse consecutive spaces
    text_clean = text_clean.replace("“", '"').replace("”", '"').replace("’", "'")
    text_clean = re.sub(r"[ ]{2,}", " ", text_clean)
    return text_clean


def crop_excerpt(text: str, start_ratio: float = 0.25, length_ratio: float = 0.5) -> str:
    """
    Attack 3: Extracts a partial fragment or paragraph excerpt of the text.
    Simulates a leaker quoting only a small portion into a chat app.
    """
    words = text.split(" ")
    if len(words) <= 10:
        return text

    total_words = len(words)
    start_idx = int(total_words * start_ratio)
    span = max(10, int(total_words * length_ratio))
    end_idx = min(total_words, start_idx + span)

    return " ".join(words[start_idx:end_idx])


def inject_typos(text: str, error_rate: float = 0.05, seed: int = 42) -> str:
    """
    Attack 4: Simulates manual transcription errors or OCR noise.
    Randomly alters, drops, or substitutes alphabetic characters with error_rate probability.
    """
    rng = random.Random(seed)
    chars = list(text)
    out = []

    for c in chars:
        if c.isalpha() and rng.random() < error_rate:
            op = rng.choice(["swap", "drop", "sub"])
            if op == "swap":
                out.append(chr(ord(c) ^ 1))
            elif op == "drop":
                continue
            elif op == "sub":
                out.append(rng.choice("abcdefghijklmnopqrstuvwxyz"))
        else:
            out.append(c)

    return "".join(out)
