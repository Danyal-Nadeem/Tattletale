import pytest
from src.layers.l1_zerowidth import embed_l1, extract_l1, has_l1_fingerprint
from src.layers.l2_whitespace import embed_l2, extract_l2, has_l2_fingerprint
from src.attacks.text_attacks import strip_zero_width, normalize_whitespace, crop_excerpt
from src.attacks.collusion import collusion_attack


def test_strip_zero_width_attack():
    text = "Confidential memorandum for executive board."
    watermarked = embed_l1(text, "10101100")
    assert has_l1_fingerprint(watermarked) is True

    stripped = strip_zero_width(watermarked)
    assert has_l1_fingerprint(stripped) is False
    assert extract_l1(stripped) == ""


def test_normalize_whitespace_attack():
    text = "Confidential memorandum for executive board."
    watermarked = embed_l2(text, "11001100")
    assert has_l2_fingerprint(watermarked) is True

    normalized = normalize_whitespace(watermarked)
    assert has_l2_fingerprint(normalized) is False


def test_crop_excerpt():
    text = "Word " * 50
    cropped = crop_excerpt(text, start_ratio=0.2, length_ratio=0.3)
    words = cropped.split()
    assert len(words) < 50
    assert len(words) >= 10


def test_collusion_attack():
    t_a = "Paragraph 1 from Alice.\n\nParagraph 2 from Alice."
    t_b = "Paragraph 1 from Bob.\n\nParagraph 2 from Bob."
    blended = collusion_attack(t_a, t_b, mode="alternate_paragraphs")
    assert "Alice" in blended
    assert "Bob" in blended
