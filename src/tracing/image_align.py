"""
OpenCV Screenshot Alignment, Homography Unwarping, and OCR Pipeline.
Handles smartphone camera captures and cropped/skewed screen captures.
"""

from typing import Tuple, Optional, Dict, Any
from pathlib import Path
import cv2
import numpy as np
from PIL import Image
import pytesseract

from src.layers.l4_dct_pdf import extract_l4_image
from src.layers.l3_synonyms import extract_l3


def to_cv2_image(img_input) -> np.ndarray:
    """Converts file path, PIL Image, or numpy array into an OpenCV BGR numpy array."""
    if isinstance(img_input, (str, Path)):
        img = cv2.imread(str(img_input))
        if img is None:
            pil_img = Image.open(str(img_input)).convert("RGB")
            return cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)
        return img
    elif isinstance(img_input, Image.Image):
        return cv2.cvtColor(np.array(img_input.convert("RGB")), cv2.COLOR_RGB2BGR)
    elif isinstance(img_input, np.ndarray):
        if len(img_input.shape) == 2:
            return cv2.cvtColor(img_input, cv2.COLOR_GRAY2BGR)
        return img_input
    raise ValueError(f"Unsupported image input type: {type(img_input)}")


def align_and_unwarp_screenshot(
    leaked_image_input,
    reference_template_input
) -> Tuple[np.ndarray, bool, str]:
    """
    Aligns and unwarps a photographed or cropped screenshot back to the reference page geometry
    using SIFT/ORB feature matching and Homography estimation.
    
    Returns (aligned_image, success_flag, message).
    """
    img_leaked = to_cv2_image(leaked_image_input)
    img_ref = to_cv2_image(reference_template_input)

    ref_h, ref_w = img_ref.shape[:2]

    # Convert to grayscale for detector
    gray_leaked = cv2.cvtColor(img_leaked, cv2.COLOR_BGR2GRAY)
    gray_ref = cv2.cvtColor(img_ref, cv2.COLOR_BGR2GRAY)

    # Try SIFT first for high accuracy, fallback to ORB
    try:
        detector = cv2.SIFT_create(nfeatures=2000)
        norm_type = cv2.NORM_L2
    except Exception:
        detector = cv2.ORB_create(nfeatures=2000)
        norm_type = cv2.NORM_HAMMING

    kp1, des1 = detector.detectAndCompute(gray_leaked, None)
    kp2, des2 = detector.detectAndCompute(gray_ref, None)

    if des1 is None or des2 is None or len(kp1) < 4 or len(kp2) < 4:
        # Fallback to direct resize if no keypoints found
        resized = cv2.resize(img_leaked, (ref_w, ref_h))
        return resized, False, "Insufficient feature points detected; used proportional resizing."

    matcher = cv2.BFMatcher(norm_type)
    knn_matches = matcher.knnMatch(des1, des2, k=2)

    # Lowe's ratio test to filter false positives
    good_matches = []
    for m, n in knn_matches:
        if m.distance < 0.75 * n.distance:
            good_matches.append(m)

    if len(good_matches) < 4:
        resized = cv2.resize(img_leaked, (ref_w, ref_h))
        return resized, False, f"Only {len(good_matches)} feature matches found; minimum 4 required for homography."

    src_pts = np.float32([kp1[m.queryIdx].pt for m in good_matches]).reshape(-1, 1, 2)
    dst_pts = np.float32([kp2[m.trainIdx].pt for m in good_matches]).reshape(-1, 1, 2)

    # Compute Homography matrix
    H, mask = cv2.findHomography(src_pts, dst_pts, cv2.RANSAC, 5.0)

    if H is None:
        resized = cv2.resize(img_leaked, (ref_w, ref_h))
        return resized, False, "Homography calculation failed; used proportional resizing."

    # Warp leaked image to reference coordinates
    aligned = cv2.warpPerspective(img_leaked, H, (ref_w, ref_h))
    return aligned, True, f"Successfully aligned and unwarped screenshot with {len(good_matches)} feature matches."


def extract_text_and_watermark_from_image(
    image_input,
    reference_template_input = None,
    site_key: bytes = b"",
) -> Dict[str, Any]:
    """
    Full screenshot investigation pipeline:
    1. Unwarps image against reference template if available.
    2. Extracts L4 DCT watermark from pixel data.
    3. Performs Tesseract OCR text extraction.
    4. Extracts L3 synonym bits from the recognized text.
    """
    img_bgr = to_cv2_image(image_input)
    original_bgr = img_bgr
    is_aligned = False
    alignment_msg = "No reference template provided; direct extraction."

    if reference_template_input is not None:
        img_bgr, is_aligned, alignment_msg = align_and_unwarp_screenshot(
            img_bgr, reference_template_input
        )

    # 1. Extract L4 DCT bits. A homography-aligned image covers exactly the reference page,
    # so it is resampled onto the canonical block grid. If alignment failed (or locked onto
    # nothing), read the untouched capture blind: the fallback's proportional resize distorts
    # cropped captures.
    l4_bits = ""
    if is_aligned:
        l4_bits = extract_l4_image(cv2.cvtColor(img_bgr, cv2.COLOR_BGR2RGB), aligned=True)
    if not l4_bits:
        l4_bits = extract_l4_image(cv2.cvtColor(original_bgr, cv2.COLOR_BGR2RGB))

    # 2. Extract text via Tesseract OCR
    ocr_text = ""
    try:
        # Preprocessing for OCR: Grayscale + Otsu thresholding
        gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
        denoised = cv2.fastNlMeansDenoising(gray, h=10)
        ocr_text = pytesseract.image_to_string(denoised)
    except Exception as e:
        ocr_text = ""

    # 3. Extract L3 synonym bits from OCR text (keyed site selection)
    l3_bits = extract_l3(ocr_text, site_key) if ocr_text and site_key else ""

    return {
        "is_aligned": is_aligned,
        "alignment_msg": alignment_msg,
        "aligned_image_bgr": img_bgr,
        "ocr_text": ocr_text,
        "L3": l3_bits,
        "L4": l4_bits,
    }
