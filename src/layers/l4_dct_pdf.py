"""
Layer 4: Spread-Spectrum 2D-DCT PDF and Image Steganography.
Embeds fingerprint bits into mid-frequency 2D-DCT coefficients of document pages.
Resilient against screen captures, JPEG compression (Quality 20-50%), and resizing.

Geometry contract (what makes extraction resolution-independent):
  * Every page is rasterised at ``L4_RENDER_DPI`` and the frame is tiled over the page's
    8x8 luminance blocks in row-major order; block ``(by, bx)`` carries frame bit
    ``(by * blocks_per_row + bx) mod frame_len``.
  * The watermarked raster is placed back on a page of the *original* size, so rendering
    the output PDF at ``L4_RENDER_DPI`` reproduces the embedded pixel grid exactly.
  * The extractor resamples a received image onto that canonical page raster (or, for a
    pure crop, searches the block-grid origin) before reading blocks, then folds all
    blocks that carry the same frame bit with soft (confidence-weighted) votes.
"""

import io
from dataclasses import dataclass
from pathlib import Path
from typing import Tuple, List, Optional
import cv2
import numpy as np
from scipy.fft import dct
from PIL import Image
import pymupdf  # PyMuPDF
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from src.config import (
    CODEWORD_BYTES,
    DCT_ALPHA,
    DCT_BLOCK_SIZE,
    DCT_FREQ_U,
    DCT_FREQ_V,
    RS_ECC_BYTES,
    SYNC_MARKER,
)
from src.core.bit_stream import repeat_to_length
from src.layers.l1_zerowidth import strip_l1


# --- Geometry / decoding constants ---

L4_RENDER_DPI = 150
# Canonical raster of a US-Letter page (what create_base_pdf produces) at L4_RENDER_DPI.
L4_PAGE_PX: Tuple[int, int] = (
    round(letter[0] / 72 * L4_RENDER_DPI),
    round(letter[1] / 72 * L4_RENDER_DPI),
)
# Sync marker + RS-protected codeword: the period of the tiled frame.
L4_FRAME_BITS = (len(SYNC_MARKER) + CODEWORD_BYTES + RS_ECC_BYTES) * 8

_LUMA_WEIGHTS = np.array([0.299, 0.587, 0.114], dtype=np.float32)
_ASPECT_TOLERANCE = 0.03     # image/page aspect mismatch above which a global rescale is not tried
_ERASURE_FRACTION = 0.1      # |diff| below this fraction of alpha is an erasure, not a vote
_EMBED_PASSES = 8            # clip/rounding compensation passes while embedding
_EMBED_SETTLE = 1.0          # stop compensating once every block is within this of its target
# Lock statistic when blocks vote at random: <= 2.64 over 19 unmarked pages / noise /
# crops measured (64+ grid hypotheses each). An intact mark scores ~200+, the weakest
# genuine read measured (JPEG Q25 on a text-dense page) ~5. Below this floor the
# extractor reports "no mark" instead of returning noise as data.
L4_MIN_LOCK = 4.0


# --- 2D DCT Block Operations ---

def _differential_kernel() -> np.ndarray:
    """
    8x8 kernel K such that ``sum(K * block) == DCT(u1, v1) - DCT(u2, v2)`` for an
    orthonormal 2D DCT-II. Adding ``t * K`` to a block moves that difference by ``2t``.
    """
    basis = dct(np.eye(DCT_BLOCK_SIZE), norm="ortho", axis=0)  # basis[u, y]
    u1, v1 = DCT_FREQ_U, DCT_FREQ_V
    u2, v2 = DCT_FREQ_V, DCT_FREQ_U
    return (np.outer(basis[u1], basis[v1]) - np.outer(basis[u2], basis[v2])).astype(np.float32)


_KERNEL = _differential_kernel()


def _to_luma(image_arr: np.ndarray) -> np.ndarray:
    """Luminance plane (float32). Grayscale input is used as-is."""
    if image_arr.ndim == 3:
        return image_arr[:, :, :3].astype(np.float32) @ _LUMA_WEIGHTS
    return image_arr.astype(np.float32)


def _diff_map(luma: np.ndarray) -> np.ndarray:
    """
    DCT differential for an 8x8 window whose top-left corner is every pixel (y, x):
    ``D[y, x] = sum(K * luma[y:y+8, x:x+8])``. Only positions with a full window are valid.
    """
    return cv2.filter2D(
        luma, cv2.CV_32F, _KERNEL, anchor=(0, 0), borderType=cv2.BORDER_REFLECT
    )


def _block_diffs(diff_map: np.ndarray, dy: int = 0, dx: int = 0) -> np.ndarray:
    """Per-block differentials of the 8x8 grid whose origin is pixel (dy, dx)."""
    b = DCT_BLOCK_SIZE
    h, w = diff_map.shape
    n_by, n_bx = (h - dy) // b, (w - dx) // b
    return diff_map[dy:dy + n_by * b:b, dx:dx + n_bx * b:b]


def embed_dct_into_image(image_arr: np.ndarray, bitstring: str, alpha: float = DCT_ALPHA) -> np.ndarray:
    """
    Embeds bitstream into the 8x8 blocks of an image's luminance using differential DCT
    coefficient modulation (the same offset is applied to every RGB channel, so the
    luminance plane that extraction reads carries the full strength).
    Bit 1: DCT(u1, v1) - DCT(u2, v2) >= alpha
    Bit 0: DCT(u2, v2) - DCT(u1, v1) >= alpha

    Clipping to [0, 255] and rounding to integers erode the margin (a white page cannot
    be brightened), so the modulation is re-measured on the quantised result and topped up.
    """
    b = DCT_BLOCK_SIZE
    h, w = image_arr.shape[:2]
    n_by, n_bx = h // b, w // b
    total_blocks = n_by * n_bx

    if total_blocks == 0 or not bitstring:
        return image_arr

    full_bits = repeat_to_length(bitstring, total_blocks)
    sign = np.where(
        np.frombuffer(full_bits.encode("ascii"), dtype=np.uint8).reshape(n_by, n_bx) == ord("1"),
        1.0,
        -1.0,
    ).astype(np.float32)

    work = image_arr.astype(np.float32)
    region = (slice(0, n_by * b), slice(0, n_bx * b))
    current = image_arr
    for _ in range(_EMBED_PASSES):
        diffs = _block_diffs(_diff_map(_to_luma(current)))
        deficit = np.maximum(alpha - sign * diffs, 0.0) / 2.0
        if deficit.max() < _EMBED_SETTLE:
            break
        step = (sign * deficit)[:, None, :, None] * _KERNEL[None, :, None, :]
        step = step.reshape(n_by * b, n_bx * b)
        work[region] += step if work.ndim == 2 else step[:, :, None]
        current = np.rint(np.clip(work, 0, 255)).astype(np.uint8)

    return current


def extract_dct_from_image(image_arr: np.ndarray) -> str:
    """
    Raw per-block read of an image's 8x8 grid anchored at pixel (0, 0), in row-major order.
    '1' if DCT(u1, v1) - DCT(u2, v2) is clearly positive, '0' if clearly negative, and '?'
    (erasure) when |difference| is below ``_ERASURE_FRACTION * DCT_ALPHA``: a near-zero
    differential carries no information and must not be read as data.
    This performs no geometric normalisation; use ``extract_l4_image`` for real captures.
    """
    diffs = _block_diffs(_diff_map(_to_luma(image_arr))).ravel()
    erasure = _ERASURE_FRACTION * DCT_ALPHA
    return "".join("?" if abs(d) < erasure else ("1" if d > 0 else "0") for d in diffs)


@dataclass(frozen=True)
class L4Extraction:
    """Soft-decision result of reading a (possibly rescaled / cropped) page image."""
    bits: str                  # recovered frame, one hard decision per frame position
    confidence: np.ndarray     # per-bit agreement in [0, 1]; 0 means no usable votes (erasure)
    lock: float                # >= ~1 under noise; grows with the number of coherent votes
    origin: Tuple[int, int]    # (dy, dx) block-grid origin found in the normalised raster
    rescaled: bool             # True if the image was resampled onto the canonical page raster
    erased_fraction: float     # fraction of blocks too weak to vote


def _fold(block_diffs: np.ndarray, stride: int, frame_len: int, alpha: float) -> Tuple[np.ndarray, np.ndarray, float, float]:
    """
    Soft-combines every block that carries the same frame bit.
    Returns (votes per bit, valid-vote count per bit, lock statistic, erased fraction).
    """
    n_by, n_bx = block_diffs.shape
    weights = np.clip(block_diffs / alpha, -1.0, 1.0)
    valid = np.abs(block_diffs) >= _ERASURE_FRACTION * alpha
    weights = np.where(valid, weights, 0.0)
    slot = ((np.arange(n_by)[:, None] * stride + np.arange(n_bx)[None, :]) % frame_len).ravel()
    votes = np.bincount(slot, weights=weights.ravel(), minlength=frame_len)
    counts = np.bincount(slot, weights=valid.ravel().astype(np.float64), minlength=frame_len)
    energy = float(np.sum(weights * weights))
    lock = float(np.sum(votes * votes) / energy) if energy > 0 else 0.0
    return votes, counts, lock, 1.0 - float(valid.mean())


def _load_image_array(image_input) -> np.ndarray:
    if isinstance(image_input, (str, Path)):
        return np.array(Image.open(str(image_input)).convert("RGB"))
    if isinstance(image_input, Image.Image):
        return np.array(image_input.convert("RGB"))
    return np.array(image_input)


def extract_l4_soft(
    image_input,
    *,
    aligned: bool = False,
    frame_len: int = L4_FRAME_BITS,
    page_px: Tuple[int, int] = L4_PAGE_PX,
) -> L4Extraction:
    """
    Resolution-independent L4 read-out.

    ``aligned=True`` means the image already covers exactly the whole page (e.g. it was
    warped onto a reference render): it is resampled onto the canonical page raster and
    nothing else is tried. Otherwise two geometric hypotheses compete and the one whose
    blocks vote most coherently wins:
      * rescale  - the image is the whole page at another resolution -> resample to ``page_px``;
      * native   - the image is a crop (or already canonical) at the embedding resolution.
    For each, the 8x8 block-grid origin is searched over all 64 pixel phases.
    """
    page_w, page_h = page_px
    stride = page_w // DCT_BLOCK_SIZE  # blocks per row at embed time
    luma = _to_luma(_load_image_array(image_input))
    h, w = luma.shape

    def to_page_raster() -> np.ndarray:
        interp = cv2.INTER_AREA if w > page_w else cv2.INTER_CUBIC
        return cv2.resize(luma, (page_w, page_h), interpolation=interp)

    candidates: List[Tuple[np.ndarray, bool]] = []
    if (w, h) == (page_w, page_h):
        candidates.append((luma, False))
    elif aligned:
        # An aligned image is the whole page, whatever its pixel size.
        candidates.append((to_page_raster(), True))
    else:
        if abs((w / h) / (page_w / page_h) - 1.0) <= _ASPECT_TOLERANCE:
            candidates.append((to_page_raster(), True))
        if w <= page_w and h <= page_h:
            # A crop of the embedded raster can never be larger than the page itself.
            candidates.append((luma, False))

    best: Optional[Tuple[float, Tuple[np.ndarray, np.ndarray, float, float], Tuple[int, int], bool]] = None
    for candidate, rescaled in candidates:
        diff_map = _diff_map(candidate)
        for dy in range(DCT_BLOCK_SIZE):
            for dx in range(DCT_BLOCK_SIZE):
                diffs = _block_diffs(diff_map, dy, dx)
                if diffs.size == 0:
                    continue
                folded = _fold(diffs, stride, frame_len, DCT_ALPHA)
                if best is None or folded[2] > best[0]:
                    best = (folded[2], folded, (dy, dx), rescaled)

    if best is None:
        return L4Extraction("", np.zeros(0), 0.0, (0, 0), False, 1.0)

    lock, (votes, counts, _, erased), origin, rescaled = best
    confidence = np.divide(np.abs(votes), counts, out=np.zeros_like(votes), where=counts > 0)
    if lock < L4_MIN_LOCK:
        # No coherent watermark under any geometry: report absence, never noise as data.
        return L4Extraction("", confidence, lock, origin, rescaled, erased)
    bits = "".join("1" if v > 0 else "0" for v in votes)
    return L4Extraction(bits, confidence, lock, origin, rescaled, erased)


def extract_l4_image(image_input, *, aligned: bool = False, frame_len: int = L4_FRAME_BITS) -> str:
    """
    Recovers the tiled L4 frame (``frame_len`` bits, cyclic phase unknown) from an image
    (numpy array, PIL Image, or file path). See ``extract_l4_soft`` for confidences.
    """
    return extract_l4_soft(image_input, aligned=aligned, frame_len=frame_len).bits


# --- PDF Generation and Embedding ---

def create_base_pdf(
    output_pdf_path: Path,
    title: str,
    body_text: str,
    recipient_name: str,
    confidential_notice: str = "CONFIDENTIAL - AUTHORIZED RECIPIENT ONLY"
) -> None:
    """Generates a clean PDF document using ReportLab."""
    doc = SimpleDocTemplate(
        str(output_pdf_path),
        pagesize=letter,
        rightMargin=54,
        leftMargin=54,
        topMargin=54,
        bottomMargin=54,
    )
    styles = getSampleStyleSheet()

    header_style = ParagraphStyle(
        "HeaderNotice",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#7F1D1D"),
        alignment=1,  # Center
        spaceAfter=15,
    )
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Heading1"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#1E293B"),
        spaceAfter=12,
    )
    meta_style = ParagraphStyle(
        "DocMeta",
        parent=styles["Italic"],
        fontSize=10,
        textColor=colors.HexColor("#64748B"),
        spaceAfter=20,
    )
    body_style = ParagraphStyle(
        "DocBody",
        parent=styles["Normal"],
        fontSize=11,
        leading=16,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=12,
    )

    story = [
        Paragraph(f"<b>[{confidential_notice}]</b>", header_style),
        Paragraph(title, title_style),
        Paragraph(f"Issued To: <b>{recipient_name}</b> | Classification: RESTRICTED", meta_style),
        Spacer(1, 10),
    ]

    clean_body = strip_l1(body_text)
    for paragraph in clean_body.split("\n\n"):
        p_clean = paragraph.strip()
        if p_clean:
            story.append(Paragraph(p_clean.replace("\n", "<br/>"), body_style))
            story.append(Spacer(1, 6))

    doc.build(story)


def embed_l4_pdf(
    source_pdf_path: Path,
    watermarked_pdf_path: Path,
    bitstring: str
) -> None:
    """
    Renders source PDF pages at ``L4_RENDER_DPI``, applies 2D DCT watermark modulation,
    and saves the output PDF. Each watermarked raster is placed (losslessly, as PNG) on a
    page of the source page's original size, so rendering the output at ``L4_RENDER_DPI``
    returns exactly the embedded pixel grid.
    """
    doc = pymupdf.open(str(source_pdf_path))
    out_doc = pymupdf.open()

    for page in doc:
        pix = page.get_pixmap(dpi=L4_RENDER_DPI)
        img_np = np.array(Image.frombytes("RGB", [pix.width, pix.height], pix.samples))

        wm_np = embed_dct_into_image(img_np, bitstring)

        png = io.BytesIO()
        Image.fromarray(wm_np).save(png, format="PNG")
        out_page = out_doc.new_page(width=page.rect.width, height=page.rect.height)
        out_page.insert_image(out_page.rect, stream=png.getvalue())

    doc.close()
    out_doc.save(str(watermarked_pdf_path))
    out_doc.close()
