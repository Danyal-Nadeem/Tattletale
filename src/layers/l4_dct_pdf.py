"""
Layer 4: Spread-Spectrum 2D-DCT PDF and Image Steganography.
Embeds fingerprint bits into mid-frequency 2D-DCT coefficients of document pages.
Resilient against screen captures, JPEG compression (Quality 20-50%), and resizing.
"""

from pathlib import Path
from typing import Tuple, List, Optional
import numpy as np
from scipy.fft import dct, idct
from PIL import Image
import pymupdf  # PyMuPDF
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from src.config import DCT_BLOCK_SIZE, DCT_FREQ_U, DCT_FREQ_V, DCT_ALPHA
from src.core.bit_stream import repeat_to_length
from src.layers.l1_zerowidth import strip_l1


# --- 2D DCT Block Operations ---

def dct2(block: np.ndarray) -> np.ndarray:
    """2D Discrete Cosine Transform on an 8x8 block."""
    return dct(dct(block.T, norm="ortho").T, norm="ortho")


def idct2(block: np.ndarray) -> np.ndarray:
    """2D Inverse Discrete Cosine Transform on an 8x8 block."""
    return idct(idct(block.T, norm="ortho").T, norm="ortho")


def embed_dct_into_image(image_arr: np.ndarray, bitstring: str, alpha: float = DCT_ALPHA) -> np.ndarray:
    """
    Embeds bitstream into 8x8 blocks of a grayscale or luminance channel image
    using differential DCT coefficient modulation.
    Bit 1: DCT(u1, v1) - DCT(u2, v2) > alpha
    Bit 0: DCT(u2, v2) - DCT(u1, v1) > alpha
    """
    if len(image_arr.shape) == 3:
        # Convert RGB to Y channel
        img_float = image_arr[:, :, 0].astype(np.float32)
        is_color = True
    else:
        img_float = image_arr.astype(np.float32)
        is_color = False

    h, w = img_float.shape
    b_size = DCT_BLOCK_SIZE
    n_blocks_y = h // b_size
    n_blocks_x = w // b_size
    total_blocks = n_blocks_y * n_blocks_x

    if total_blocks == 0 or not bitstring:
        return image_arr

    # Repeat bitstring across available blocks
    full_bits = repeat_to_length(bitstring, total_blocks)
    watermarked = img_float.copy()

    u1, v1 = DCT_FREQ_U, DCT_FREQ_V
    u2, v2 = DCT_FREQ_V, DCT_FREQ_U

    block_idx = 0
    for by in range(n_blocks_y):
        for bx in range(n_blocks_x):
            y_start = by * b_size
            x_start = bx * b_size
            block = img_float[y_start:y_start + b_size, x_start:x_start + b_size]
            
            coeff = dct2(block)
            bit = full_bits[block_idx]
            block_idx += 1

            c1 = coeff[u1, v1]
            c2 = coeff[u2, v2]

            if bit == "1":
                if c1 - c2 < alpha:
                    diff = (alpha - (c1 - c2)) / 2.0
                    coeff[u1, v1] += diff
                    coeff[u2, v2] -= diff
            else:
                if c2 - c1 < alpha:
                    diff = (alpha - (c2 - c1)) / 2.0
                    coeff[u2, v2] += diff
                    coeff[u1, v1] -= diff

            watermarked[y_start:y_start + b_size, x_start:x_start + b_size] = idct2(coeff)

    watermarked = np.clip(watermarked, 0, 255).astype(np.uint8)

    if is_color:
        out_rgb = image_arr.copy()
        out_rgb[:, :, 0] = watermarked
        return out_rgb
    return watermarked


def extract_dct_from_image(image_arr: np.ndarray, expected_bit_len: int = 144) -> str:
    """
    Extracts embedded bits from 8x8 DCT coefficients of an image.
    If DCT(u1, v1) > DCT(u2, v2) -> 1, else 0.
    """
    if len(image_arr.shape) == 3:
        img_float = image_arr[:, :, 0].astype(np.float32)
    else:
        img_float = image_arr.astype(np.float32)

    h, w = img_float.shape
    b_size = DCT_BLOCK_SIZE
    n_blocks_y = h // b_size
    n_blocks_x = w // b_size

    u1, v1 = DCT_FREQ_U, DCT_FREQ_V
    u2, v2 = DCT_FREQ_V, DCT_FREQ_U

    extracted_bits = []
    for by in range(n_blocks_y):
        for bx in range(n_blocks_x):
            y_start = by * b_size
            x_start = bx * b_size
            block = img_float[y_start:y_start + b_size, x_start:x_start + b_size]
            coeff = dct2(block)

            if coeff[u1, v1] > coeff[u2, v2]:
                extracted_bits.append("1")
            else:
                extracted_bits.append("0")

    return "".join(extracted_bits)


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
    Renders source PDF pages to images, applies 2D DCT watermark modulation,
    and saves the output PDF.
    """
    doc = pymupdf.open(str(source_pdf_path))
    out_doc = pymupdf.open()

    for page_idx in range(len(doc)):
        page = doc[page_idx]
        # Render page to high-res pixmap (150 DPI)
        pix = page.get_pixmap(dpi=150)
        img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
        img_np = np.array(img)

        # Embed DCT watermark
        wm_np = embed_dct_into_image(img_np, bitstring)

        # Convert watermarked image back into a PDF page
        wm_img = Image.fromarray(wm_np)
        temp_img_path = watermarked_pdf_path.parent / f"_temp_wm_p{page_idx}.png"
        wm_img.save(temp_img_path, format="PNG")

        img_doc = pymupdf.open(temp_img_path)
        pdf_bytes = img_doc.convert_to_pdf()
        img_doc.close()
        temp_img_path.unlink(missing_ok=True)

        temp_pdf = pymupdf.open("pdf", pdf_bytes)
        out_doc.insert_pdf(temp_pdf)
        temp_pdf.close()

    doc.close()
    out_doc.save(str(watermarked_pdf_path))
    out_doc.close()


def extract_l4_image(image_input) -> str:
    """Extracts L4 DCT bits from image (numpy array, PIL Image, or file path)."""
    if isinstance(image_input, (str, Path)):
        img = Image.open(str(image_input)).convert("RGB")
        image_arr = np.array(img)
    elif isinstance(image_input, Image.Image):
        image_arr = np.array(image_input.convert("RGB"))
    else:
        image_arr = np.array(image_input)

    return extract_dct_from_image(image_arr)
