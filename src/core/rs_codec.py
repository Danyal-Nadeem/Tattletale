"""
Reed-Solomon Error Correction and Frame Synchronization Module.
Provides resilience against bitflips, noise, and excerpting.
"""

from typing import Tuple, Optional
import reedsolo
from src.config import RS_ECC_BYTES, SYNC_MARKER, CODEWORD_BYTES
from src.core.bit_stream import bytes_to_bits, bits_to_bytes, find_sync_marker


def get_rs_codec(ecc_bytes: int = RS_ECC_BYTES) -> reedsolo.RSCodec:
    """Instantiate a Reed-Solomon codec with specified parity byte count."""
    return reedsolo.RSCodec(ecc_bytes)


def encode_codeword_frame(
    codeword: bytes,
    ecc_bytes: int = RS_ECC_BYTES,
    sync_marker: bytes = SYNC_MARKER
) -> bytes:
    """
    Encodes codeword with Reed-Solomon ECC and prepends the synchronization marker.
    Frame layout: [SYNC_MARKER (2 bytes)] + [Codeword (8 bytes) + RS Parity (8 bytes)]
    Total frame = 18 bytes (144 bits).
    """
    codec = get_rs_codec(ecc_bytes)
    rs_payload = codec.encode(codeword)
    return sync_marker + bytes(rs_payload)


def decode_codeword_frame(
    frame_bytes: bytes,
    ecc_bytes: int = RS_ECC_BYTES,
    sync_marker: bytes = SYNC_MARKER
) -> Tuple[Optional[bytes], bool]:
    """
    Decodes an 18-byte frame, strips sync marker, and applies Reed-Solomon error correction.
    Returns (decoded_codeword, is_valid).
    """
    marker_len = len(sync_marker)
    if len(frame_bytes) < marker_len + ecc_bytes:
        return None, False

    # Check and strip marker if present at start
    if frame_bytes.startswith(sync_marker):
        payload = frame_bytes[marker_len:]
    else:
        payload = frame_bytes

    codec = get_rs_codec(ecc_bytes)
    try:
        decoded_bytearray, _, _ = codec.decode(payload)
        return bytes(decoded_bytearray), True
    except reedsolo.ReedSolomonError:
        return None, False


def scan_and_decode_bitstream(
    raw_bits: str,
    codeword_len: int = CODEWORD_BYTES,
    ecc_bytes: int = RS_ECC_BYTES,
    sync_marker: bytes = SYNC_MARKER
) -> Tuple[Optional[bytes], bool, float]:
    """
    Scans a raw, noisy, or excerpted bitstream for the sync marker,
    extracts the candidate frame, and applies Reed-Solomon decoding.
    
    Returns (recovered_codeword, is_perfect_decode, sync_match_quality).
    """
    marker_bits = bytes_to_bits(sync_marker)
    frame_byte_len = len(sync_marker) + codeword_len + ecc_bytes
    frame_bit_len = frame_byte_len * 8

    if len(raw_bits) < frame_bit_len:
        # Stream is shorter than a single full frame
        # Still attempt direct decode on whatever bytes we can form
        candidate_bytes = bits_to_bytes(raw_bits)
        recovered, ok = decode_codeword_frame(candidate_bytes, ecc_bytes, sync_marker)
        return recovered, ok, 0.5 if ok else 0.0

    # Scan for sync marker
    best_offset, marker_sim = find_sync_marker(raw_bits, marker_bits)
    
    if best_offset != -1 and marker_sim >= 0.75:
        # Extract frame window starting at best_offset
        window_bits = raw_bits[best_offset:best_offset + frame_bit_len]
        window_bytes = bits_to_bytes(window_bits)
        recovered, ok = decode_codeword_frame(window_bytes, ecc_bytes, sync_marker)
        if ok:
            return recovered, True, marker_sim

    # Sliding window search over candidate 18-byte chunks
    step = 8  # Byte-aligned sliding window
    for start in range(0, len(raw_bits) - frame_bit_len + 1, step):
        window_bits = raw_bits[start:start + frame_bit_len]
        window_bytes = bits_to_bytes(window_bits)
        recovered, ok = decode_codeword_frame(window_bytes, ecc_bytes, sync_marker)
        if ok:
            return recovered, True, 1.0

    return None, False, 0.0
