import pytest
import numpy as np
from src.layers.l1_zerowidth import embed_l1, extract_l1, has_l1_fingerprint
from src.layers.l2_whitespace import embed_l2, extract_l2, has_l2_fingerprint
from src.layers.l3_synonyms import embed_l3, extract_l3
from src.layers.l4_dct_pdf import embed_dct_into_image, extract_dct_from_image


def test_layer1_zerowidth():
    text = "The quick brown fox jumps over the lazy dog."
    bits = "101100101101"

    watermarked = embed_l1(text, bits)
    assert has_l1_fingerprint(watermarked) is True

    extracted = extract_l1(watermarked)
    # Extracted bits should begin with the embedded bits
    assert extracted.startswith(bits)


def test_layer2_whitespace():
    text = "Information security requires robust defense in depth across all layers."
    bits = "10101101"

    watermarked = embed_l2(text, bits)
    assert has_l2_fingerprint(watermarked) is True

    extracted = extract_l2(watermarked)
    assert len(extracted) > 0
    assert extracted.startswith(bits[:len(extracted)])


def test_layer3_synonyms():
    # Uses trigger words: "begin" (0) / "start" (1), "purchase" (0) / "buy" (1), "utilize" (0) / "use" (1)
    text = "We will begin to purchase equipment and utilize modern cryptographic tools."
    bits = "101"  # "start", "purchase", "use"

    watermarked = embed_l3(text, bits)
    assert "start" in watermarked.lower()
    assert "purchase" in watermarked.lower()
    assert "use" in watermarked.lower()

    extracted = extract_l3(watermarked)
    assert extracted.startswith("101")


def test_layer4_dct_image():
    # 64x64 synthetic gray image
    img = np.full((64, 64), 128, dtype=np.uint8)
    # Add some natural texture
    img[::2, ::2] = 140
    img[1::2, 1::2] = 116

    bits = "10110010"
    wm_img = embed_dct_into_image(img, bits)
    extracted = extract_dct_from_image(wm_img)

    # Verify that first 8 bits match
    assert extracted[:len(bits)] == bits
