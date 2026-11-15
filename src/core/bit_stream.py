"""
Bit manipulation and stream utility functions.
"""

from typing import Tuple


def bytes_to_bits(data: bytes) -> str:
    """Convert bytes into a string of '0' and '1' characters."""
    return "".join(f"{byte:08b}" for byte in data)


def bits_to_bytes(bits: str) -> bytes:
    """Convert a string of '0' and '1' into bytes (truncated to whole bytes)."""
    # Truncate to multiple of 8
    clean_len = (len(bits) // 8) * 8
    clean_bits = bits[:clean_len]
    if not clean_bits:
        return b""
    return bytes(int(clean_bits[i:i + 8], 2) for i in range(0, len(clean_bits), 8))


def repeat_to_length(bitstring: str, target_length: int) -> str:
    """Repeat a bitstring until it reaches at least target_length."""
    if not bitstring:
        return "0" * target_length
    repeats = (target_length // len(bitstring)) + 1
    return (bitstring * repeats)[:target_length]


def hamming_distance(s1: str, s2: str) -> int:
    """Calculate Hamming distance between two bitstrings of equal length."""
    length = min(len(s1), len(s2))
    dist = sum(c1 != c2 for c1, c2 in zip(s1[:length], s2[:length]))
    return dist + abs(len(s1) - len(s2))


def hamming_similarity(s1: str, s2: str) -> float:
    """Calculate normalized similarity [0.0 to 1.0] between two bitstrings."""
    if not s1 or not s2:
        return 0.0
    comp_len = min(len(s1), len(s2))
    if comp_len == 0:
        return 0.0
    matches = sum(c1 == c2 for c1, c2 in zip(s1[:comp_len], s2[:comp_len]))
    return matches / comp_len


def find_sync_marker(bits: str, marker_bits: str) -> Tuple[int, float]:
    """
    Search for synchronization marker bits within a bitstream.
    Returns (best_offset, best_match_rate).
    """
    if len(bits) < len(marker_bits):
        return -1, 0.0

    marker_len = len(marker_bits)
    best_offset = -1
    best_similarity = 0.0

    # Scan all possible bit alignments
    for offset in range(len(bits) - marker_len + 1):
        window = bits[offset:offset + marker_len]
        sim = hamming_similarity(window, marker_bits)
        if sim > best_similarity:
            best_similarity = sim
            best_offset = offset
            if sim == 1.0:
                break

    return best_offset, best_similarity
