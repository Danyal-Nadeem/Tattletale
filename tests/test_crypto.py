from src.core.bit_stream import bits_to_bytes, bytes_to_bits
from src.core.hmac_util import generate_codeword, verify_codeword
from src.core.rs_codec import decode_codeword_frame, encode_codeword_frame


def test_hmac_codeword_unforgeability():
    key1 = "secret-key-1"
    key2 = "attacker-key-2"
    doc_id = "exam-2026"
    recip = "student_42"

    cw1 = generate_codeword(key1, doc_id, recip)
    cw2 = generate_codeword(key2, doc_id, recip)

    assert len(cw1) == 8  # 64 bits
    assert cw1 != cw2     # Attacker cannot reproduce authentic codeword without key
    assert verify_codeword(key1, doc_id, recip, cw1) is True
    assert verify_codeword(key1, doc_id, recip, cw2) is False


def test_bit_stream_conversions():
    original_bytes = b"\xDE\xAD\xBE\xEF\x01\x23\x45\x67"
    bits = bytes_to_bits(original_bytes)
    assert len(bits) == 64
    recovered_bytes = bits_to_bytes(bits)
    assert recovered_bytes == original_bytes


def test_reed_solomon_error_correction():
    codeword = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    frame = encode_codeword_frame(codeword, ecc_bytes=8)

    # 1. Clean decode
    recovered, ok = decode_codeword_frame(frame, ecc_bytes=8)
    assert ok is True
    assert recovered == codeword

    # 2. Corrupt up to 3 bytes in payload (RS can correct up to ecc_bytes // 2 = 4 byte errors)
    corrupted = bytearray(frame)
    corrupted[3] ^= 0xFF
    corrupted[7] ^= 0xAA
    corrupted[11] ^= 0x55

    recovered_corrupted, ok_corrupted = decode_codeword_frame(bytes(corrupted), ecc_bytes=8)
    assert ok_corrupted is True
    assert recovered_corrupted == codeword  # Successfully corrected errors!


def test_reed_solomon_rejects_more_than_correctable_errors():
    codeword = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    corrupted = bytearray(encode_codeword_frame(codeword, ecc_bytes=8))

    for index, mask in zip((2, 3, 7, 11, 14), (0xFF, 0xAA, 0x55, 0x0F, 0xF0)):
        corrupted[index] ^= mask

    recovered, ok = decode_codeword_frame(bytes(corrupted), ecc_bytes=8)

    assert ok is False
    assert recovered is None
