"""
Tattletale System Configuration and Parameters.
CS3002 Information Security Project.
"""

import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = BASE_DIR / "src"
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
GENERATED_DIR = DATA_DIR / "generated"
EVAL_DIR = BASE_DIR / "eval"
DB_PATH = DATA_DIR / "tattletale.db"

# Ensure directories exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
GENERATED_DIR.mkdir(parents=True, exist_ok=True)

# Cryptographic & Codeword Settings
# Set TATTLETALE_OWNER_KEY in any deployment. The fallback is public in this repository,
# so it is only fit for local development and tests.
DEFAULT_OWNER_KEY = os.environ.get("TATTLETALE_OWNER_KEY", "tattletale-master-secret-key-cs3002-fall2026")
CODEWORD_BYTES = 8             # 64-bit HMAC codeword
CODEWORD_BITS = CODEWORD_BYTES * 8  # Tardos code length in bits
RS_ECC_BYTES = 8               # 8 bytes parity symbols for Reed-Solomon -> 16 bytes total
SYNC_MARKER = b"\xA6\x59"      # 16-bit synchronization marker for frame alignment

# Forensic Tracing Thresholds
MIN_CONFIDENCE_THRESHOLD = 0.68       # Below 68% confidence -> INCONCLUSIVE
MIN_MARGIN_THRESHOLD = 0.12           # Best candidate must beat second-best by at least 12%
MIN_EXCERPT_WORDS = 8                 # Minimum word count to attempt attribution
SINGLE_RECIPIENT_THRESHOLD = 0.80     # Stricter floor when only one recipient is registered (no margin gate possible)
MIN_LAYER_BALANCE = 0.15              # A layer stream more lopsided than this carries no fingerprint
MAX_CHANCE_P_VALUE = 1e-3             # Max Bonferroni-corrected p-value for the winning match

# Tardos Accusation Stage
TARDOS_EPSILON1 = 1e-3          # Target probability of accusing any innocent recipient
TARDOS_PAIR_EPSILON1 = 1e-3     # Bonferroni-corrected false-accusation bound for the pair likelihood-ratio stage
TARDOS_Z_FACTOR = 1.0           # Scale on the sqrt(2 ln(N / eps1)) accusation threshold
TARDOS_MIN_VOTES = 2            # Min repeated observations of a codeword position, else erasure
TARDOS_MIN_AGREEMENT = 0.6      # Min majority fraction for a position, else erasure
TARDOS_MIXED_MIN_FRACTION = 0.25  # Min minority-vote fraction for a position to count as 'mixed' (two sources disagree)
TARDOS_MIXED_MIN_COLUMNS = 4    # Mixed positions needed before they are used as coalition evidence

# Layer Confidence Weights for Multi-Layer Fusion
LAYER_WEIGHTS = {
    "L1": 0.35,   # Zero-width Unicode
    "L2": 0.20,   # Whitespace & punctuation
    "L3": 0.25,   # Synonym substitution
    "L4": 0.20    # PDF DCT watermark
}

# L1 Zero-Width Character Encoding Table
# 2-bit symbol mapping for density
ZW_MAPPING = {
    "00": "\u200B",  # Zero-width space
    "01": "\u200C",  # Zero-width non-joiner
    "10": "\u200D",  # Zero-width joiner
    "11": "\uFEFF",  # Zero-width non-breaking space
}
ZW_REVERSE_MAPPING = {v: k for k, v in ZW_MAPPING.items()}
ZW_DELIMITER = "\u2060"  # Word Joiner used as message delimiter

# L4 DCT Watermark Parameters
DCT_BLOCK_SIZE = 8
DCT_FREQ_U = 3
DCT_FREQ_V = 4
DCT_ALPHA = 28.0  # Embedding strength for DCT spread-spectrum
