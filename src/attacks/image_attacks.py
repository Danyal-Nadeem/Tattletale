"""
Image Adversarial Attacks: Simulates smartphone photos, screenshot compression, and resizing.
"""

import io
import cv2
import numpy as np
from PIL import Image


def jpeg_compression_attack(image_arr: np.ndarray, quality: int = 30) -> np.ndarray:
    """
    Simulates aggressive lossy compression from chat apps (WhatsApp/Telegram).
    Encodes image to JPEG with specified quality (default 30%) and decodes back.
    """
    pil_img = Image.fromarray(image_arr)
    buffer = io.BytesIO()
    pil_img.save(buffer, format="JPEG", quality=quality)
    buffer.seek(0)
    recompressed = Image.open(buffer)
    return np.array(recompressed)

def rescale_image_attack(image_arr: np.ndarray, scale: float) -> np.ndarray:
    """Resizes an image to simulate a screenshot being down- or up-scaled."""
    if scale <= 0:
        raise ValueError("scale must be positive")

    h, w = image_arr.shape[:2]
    new_w, new_h = max(1, round(w * scale)), max(1, round(h * scale))
    interpolation = cv2.INTER_AREA if scale < 1 else cv2.INTER_CUBIC
    return cv2.resize(image_arr, (new_w, new_h), interpolation=interpolation)


def crop_image_attack(image_arr: np.ndarray, crop_ratio: float = 0.20) -> np.ndarray:
    """Crops the same proportion from all image edges in total."""
    if not 0 <= crop_ratio < 1:
        raise ValueError("crop_ratio must be in [0, 1)")

    h, w = image_arr.shape[:2]
    vertical_margin = min(round(h * crop_ratio / 2), (h - 1) // 2)
    horizontal_margin = min(round(w * crop_ratio / 2), (w - 1) // 2)
    return image_arr[
        vertical_margin:h - vertical_margin,
        horizontal_margin:w - horizontal_margin,
    ].copy()


def crop_and_scale_attack(image_arr: np.ndarray, scale: float = 0.5) -> np.ndarray:
    """
    Downsamples the image by scale factor, then rescales back to simulate resolution loss.
    """
    h, w = image_arr.shape[:2]
    new_w, new_h = max(32, int(w * scale)), max(32, int(h * scale))
    down = cv2.resize(image_arr, (new_w, new_h), interpolation=cv2.INTER_AREA)
    up = cv2.resize(down, (w, h), interpolation=cv2.INTER_LINEAR)
    return up


def add_gaussian_noise(image_arr: np.ndarray, sigma: float = 12.0) -> np.ndarray:
    """Simulates camera sensor noise."""
    noise = np.random.normal(0, sigma, image_arr.shape)
    noisy = np.clip(image_arr.astype(np.float32) + noise, 0, 255).astype(np.uint8)
    return noisy


def simulate_perspective_skew(image_arr: np.ndarray, max_skew_px: int = 35) -> np.ndarray:
    """
    Simulates a smartphone photo taken at a perspective angle.
    Applies a slight 4-point projective transformation.
    """
    h, w = image_arr.shape[:2]
    pts1 = np.float32([[0, 0], [w, 0], [0, h], [w, h]])
    
    # Skew corners inward/outward
    pts2 = np.float32([
        [max_skew_px, max_skew_px // 2],
        [w - max_skew_px // 2, max_skew_px],
        [max_skew_px // 2, h - max_skew_px],
        [w - max_skew_px, h - max_skew_px // 2]
    ])
    
    matrix = cv2.getPerspectiveTransform(pts1, pts2)
    skewed = cv2.warpPerspective(image_arr, matrix, (w, h), borderValue=(255, 255, 255))
    return skewed
