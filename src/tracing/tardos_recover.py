"""
Recovery of the (possibly collusion-mixed) Tardos word ``y`` from noisy layer extractions.
"""

from typing import List, Tuple

from src.config import (
    RS_ECC_BYTES,
    SYNC_MARKER,
    TARDOS_MIN_AGREEMENT,
    TARDOS_MIN_VOTES,
    TARDOS_MIXED_MIN_FRACTION,
)
from src.core.bit_stream import bytes_to_bits


def _fold(stream: str, frame_len: int) -> List[Tuple[int, int]]:
    """(zeros, ones) vote counts for each of the ``frame_len`` stream-phase columns."""
    zeros = [0] * frame_len
    ones = [0] * frame_len
    for i, ch in enumerate(stream):
        if ch == "1":
            ones[i % frame_len] += 1
        elif ch == "0":
            zeros[i % frame_len] += 1
    return list(zip(zeros, ones))


def _aligned_codeword_columns(extracted_bits: str, length: int) -> List[Tuple[int, int]]:
    """
    (zeros, ones) votes for each of the ``length`` codeword positions, after locating the frame
    start: fold the stream modulo the frame length (``16 + length + 8*RS_ECC_BYTES`` bits), then
    choose the rotation whose first 16 columns best match ``SYNC_MARKER`` (ties: lowest shift).
    The marker is identical in every recipient's copy, so colluders cannot blur it. (Mean column
    agreement is identical for every rotation, so it cannot locate the frame start by itself.)
    """
    marker_bits = bytes_to_bits(SYNC_MARKER)
    marker_len = len(marker_bits)
    frame_len = marker_len + length + RS_ECC_BYTES * 8
    columns = _fold(extracted_bits, frame_len)
    majority = [("1" if ones >= zeros else "0") if ones + zeros else "?" for zeros, ones in columns]

    best_shift = 0
    best_matches = -1
    for shift in range(frame_len):
        matches = sum(
            1
            for j in range(marker_len)
            if majority[(shift + j) % frame_len] == marker_bits[j]
        )
        if matches > best_matches:
            best_matches = matches
            best_shift = shift

    return [columns[(best_shift + marker_len + j) % frame_len] for j in range(length)]


def _effective_min_votes(columns: List[Tuple[int, int]]) -> int:
    """
    ``TARDOS_MIN_VOTES``, capped by the most repeats any column received. A document too short to
    repeat the 144-bit frame has exactly one observation per column, so demanding two would erase
    every column and silence the stage. Single observations are safe to use: both accusation tests
    are null-calibrated on ``y`` being independent of an innocent's bits, however noisy ``y`` is.
    """
    return max(1, min(TARDOS_MIN_VOTES, max((zeros + ones for zeros, ones in columns), default=0)))


def recover_consensus_bits(extracted_bits: str, length: int) -> str:
    """
    Recover the ``length``-bit codeword region from a layer's raw bit stream.

    The layers emit the full frame, ``SYNC_MARKER + codeword + RS parity``, repeated
    back-to-back starting at an unknown cyclic phase.  The frame start is located via the sync
    marker and each codeword column is majority-voted (see ``_aligned_codeword_columns``).
    A column becomes ``'?'`` when it has fewer than ``_effective_min_votes`` votes or its majority
    fraction is below ``TARDOS_MIN_AGREEMENT``.

    Returns a string of exactly ``length`` characters over ``'0' / '1' / '?'``
    (all ``'?'`` when the stream carries no usable bits).
    """
    columns = _aligned_codeword_columns(extracted_bits, length)
    min_votes = _effective_min_votes(columns)
    out = []
    for zeros, ones in columns:
        votes = zeros + ones
        if votes < min_votes or max(zeros, ones) / votes < TARDOS_MIN_AGREEMENT:
            out.append("?")
        else:
            out.append("1" if ones >= zeros else "0")
    return "".join(out)


def recover_mixed_columns(extracted_bits: str, length: int) -> List[int]:
    """
    Codeword positions where the stream carries a substantial share of *both* bit values
    (minority >= ``TARDOS_MIN_VOTES`` votes and >= ``TARDOS_MIXED_MIN_FRACTION`` of the votes).
    A single clean copy never produces such a column; a splice of two copies does exactly where
    the two codewords differ, so these are the "detected" positions of the marking assumption.
    """
    mixed = []
    for j, (zeros, ones) in enumerate(_aligned_codeword_columns(extracted_bits, length)):
        minority = min(zeros, ones)
        if minority >= TARDOS_MIN_VOTES and minority / (zeros + ones) >= TARDOS_MIXED_MIN_FRACTION:
            mixed.append(j)
    return mixed
