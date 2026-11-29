"""End-to-end L4: real PDF -> embed -> render -> (attack) -> extract -> attribute."""

import io

import cv2
import numpy as np
import pymupdf
import pytest
from PIL import Image

from src.core.bit_stream import bytes_to_bits
from src.core.rs_codec import encode_codeword_frame
from src.core.tardos import generate_tardos_codeword
from src.layers.l4_dct_pdf import (
    L4_FRAME_BITS,
    L4_RENDER_DPI,
    create_base_pdf,
    embed_l4_pdf,
    extract_l4_image,
    extract_l4_soft,
)
from src.tracing.scoring import evaluate_attribution
from src.tracing.similarity import max_cyclic_hamming_similarity

OWNER_KEY = "l4-roundtrip-test-key"
DOC_ID = "l4-roundtrip-doc"
RECIPIENT_IDS = ["U1", "U2", "U3"]

# A dense, realistic page: JPEG's dead zone swallows the mark on near-blank pages.
BODY = "\n\n".join(
    "Quarterly forecasts indicate that the committee should review the proposed budget "
    "allocations, compare them against last year's actuals, and report any material "
    "variance to the board before the end of the reporting period. " * 4
    for _ in range(9)
)


def _frame(recipient_id: str) -> str:
    return bytes_to_bits(encode_codeword_frame(generate_tardos_codeword(OWNER_KEY, DOC_ID, recipient_id)))


@pytest.fixture(scope="module")
def registry():
    return {
        rid: {
            "id": rid,
            "name": f"Recipient {rid}",
            "codeword_bits": bytes_to_bits(generate_tardos_codeword(OWNER_KEY, DOC_ID, rid)),
            "framed_bits": _frame(rid),
        }
        for rid in RECIPIENT_IDS
    }


def _render(pdf_path) -> np.ndarray:
    doc = pymupdf.open(pdf_path)
    try:
        pix = doc[0].get_pixmap(dpi=L4_RENDER_DPI)
        return np.array(Image.frombytes("RGB", [pix.width, pix.height], pix.samples))
    finally:
        doc.close()


@pytest.fixture(scope="module")
def renders(tmp_path_factory):
    """Rendered page 1 of a watermarked PDF per recipient, plus an unmarked render."""
    tmp = tmp_path_factory.mktemp("l4")
    base = tmp / "base.pdf"
    create_base_pdf(base, "Round Trip", BODY, "Recipient")
    out = {"unmarked": _render(base)}
    for rid in RECIPIENT_IDS:
        marked = tmp / f"{rid}.pdf"
        embed_l4_pdf(base, marked, _frame(rid))
        out[rid] = _render(marked)
    return out


def _jpeg(image: np.ndarray, quality: int) -> np.ndarray:
    buf = io.BytesIO()
    Image.fromarray(image).save(buf, format="JPEG", quality=quality)
    return np.array(Image.open(buf).convert("RGB"))


def _rescale(image: np.ndarray, scale: float) -> np.ndarray:
    h, w = image.shape[:2]
    interp = cv2.INTER_AREA if scale < 1 else cv2.INTER_CUBIC
    return cv2.resize(image, (round(w * scale), round(h * scale)), interpolation=interp)


def _crop(image: np.ndarray, ratio: float) -> np.ndarray:
    h, w = image.shape[:2]
    my, mx = round(h * ratio / 2), round(w * ratio / 2)
    return image[my:h - my, mx:w - mx].copy()


def test_render_of_watermarked_pdf_keeps_embedded_pixel_grid(renders):
    # Regression: the output page used to be 0.75 pt/px, so a 150 DPI render was a 1.56x
    # resample of the embedded raster and no block grid survived.
    assert renders["U1"].shape == renders["unmarked"].shape


def test_clean_roundtrip_matches_embedded_frame(renders, registry):
    for rid in RECIPIENT_IDS:
        bits = extract_l4_image(renders[rid])
        assert len(bits) == L4_FRAME_BITS
        assert max_cyclic_hamming_similarity(bits, _frame(rid)) >= 0.99
        result = evaluate_attribution({"L4": bits}, registry)
        assert result.verdict == "IDENTIFIED"
        assert result.leaker_id == rid


@pytest.mark.parametrize(
    "attack,min_similarity",
    [
        ("jpeg25", 0.95),
        ("rescale50", 0.95),
        ("rescale200", 0.99),
        ("crop20", 0.99),
    ],
)
def test_attacked_roundtrip_still_attributes_correct_recipient(renders, registry, attack, min_similarity):
    attacks = {
        "jpeg25": lambda im: _jpeg(im, 25),
        "rescale50": lambda im: _rescale(im, 0.5),
        "rescale200": lambda im: _rescale(im, 2.0),
        "crop20": lambda im: _crop(im, 0.20),
    }
    for rid in RECIPIENT_IDS:
        bits = extract_l4_image(attacks[attack](renders[rid]))
        assert max_cyclic_hamming_similarity(bits, _frame(rid)) >= min_similarity
        result = evaluate_attribution({"L4": bits}, registry)
        assert result.verdict == "IDENTIFIED"
        assert result.leaker_id == rid


def test_unmarked_page_yields_no_fingerprint(renders, registry):
    # Absence must read as absence, never as noise that happens to resemble a codeword.
    for attacked in (renders["unmarked"], _jpeg(renders["unmarked"], 25), _rescale(renders["unmarked"], 0.5)):
        assert extract_l4_image(attacked) == ""
        assert evaluate_attribution({"L4": extract_l4_image(attacked)}, registry).verdict == "INCONCLUSIVE"


def test_soft_decisions_report_confidence_and_erasures(renders):
    clean = extract_l4_soft(renders["U1"])
    assert clean.confidence.min() > 0.95
    assert clean.erased_fraction == 0.0

    # JPEG Q25 zeroes most block differentials: they must surface as erasures, with the
    # surviving votes still carrying the frame.
    degraded = extract_l4_soft(_jpeg(renders["U1"], 25))
    assert degraded.erased_fraction > 0.5
    assert degraded.confidence.mean() < clean.confidence.mean()
    assert max_cyclic_hamming_similarity(degraded.bits, _frame("U1")) >= 0.95
