"""
Layer 1: Zero-Width Unicode Steganography.
Embeds invisible Unicode code points between words.
Resilient to direct copy-paste, email, and instant messaging transfers.
"""

from typing import Tuple
from src.config import ZW_MAPPING, ZW_REVERSE_MAPPING, ZW_DELIMITER
from src.core.bit_stream import repeat_to_length


def embed_l1(text: str, bitstring: str) -> str:
    """
    Invisibly embeds bitstring into text spaces using 2-bit zero-width symbols.
    The message is delimited and repeated across all available word boundaries.
    """
    if not text or not bitstring:
        return text

    # Ensure even number of bits for 2-bit chunks
    if len(bitstring) % 2 != 0:
        bitstring += "0"

    # Convert bitstring into zero-width symbols
    encoded_symbols = "".join(
        ZW_MAPPING[bitstring[i:i + 2]] for i in range(0, len(bitstring), 2)
    )
    # Add delimiter to mark frame boundary
    framed_payload = encoded_symbols + ZW_DELIMITER

    words = text.split(" ")
    if len(words) <= 1:
        # Single word or no spaces: append payload at end invisibly
        return text + framed_payload

    # Repeat framed symbols across all space positions
    num_spaces = len(words) - 1
    repeated_symbols = repeat_to_length(framed_payload, num_spaces)

    result_parts = []
    for i, word in enumerate(words):
        result_parts.append(word)
        if i < num_spaces:
            # Place zero-width symbol attached to the space
            result_parts.append(" " + repeated_symbols[i])

    return "".join(result_parts)


def extract_l1(text: str) -> str:
    """
    Extracts embedded zero-width Unicode characters and decodes them into a bitstring.
    """
    if not text:
        return ""

    bits = []
    for ch in text:
        if ch in ZW_REVERSE_MAPPING:
            bits.append(ZW_REVERSE_MAPPING[ch])
        elif ch == ZW_DELIMITER:
            # Delimiter marker encountered
            continue

    return "".join(bits)


def has_l1_fingerprint(text: str) -> bool:
    """Check if text contains any known L1 zero-width characters."""
    return any(ch in ZW_REVERSE_MAPPING or ch == ZW_DELIMITER for ch in text)


def strip_l1(text: str) -> str:
    """Strip all L1 zero-width characters (Adversarial attack simulation)."""
    cleaned = []
    for ch in text:
        if ch not in ZW_REVERSE_MAPPING and ch != ZW_DELIMITER:
            cleaned.append(ch)
    return "".join(cleaned)
