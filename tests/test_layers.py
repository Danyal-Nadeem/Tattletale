import numpy as np

from src.layers.l1_zerowidth import embed_l1, extract_l1, has_l1_fingerprint
from src.layers.l2_whitespace import embed_l2, extract_l2, has_l2_fingerprint
from src.layers.l3_synonyms import count_l3_capacity, derive_l3_site_key, embed_l3, extract_l3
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
    text = (
        "We begin early, purchase supplies, and utilize reliable tools. "
        "It is essential to demonstrate accurate methods, obtain evidence, "
        "and require careful review before analysts select a response."
    )
    bits = "101"
    site_key = derive_l3_site_key("owner-key", "document-id")
    capacity = count_l3_capacity(text, site_key)
    watermarked = embed_l3(text, bits, site_key)
    expected = (bits * ((capacity + len(bits) - 1) // len(bits)))[:capacity]

    assert capacity > 0
    assert extract_l3(watermarked, site_key) == expected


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
