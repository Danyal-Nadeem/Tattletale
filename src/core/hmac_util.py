"""
HMAC-SHA256 Codeword Generation Module.
Guarantees unforgeability: Only the document owner possessing the secret key
can produce valid recipient codewords.
"""

import hmac
import hashlib
from typing import Dict, List, Any
from src.config import DEFAULT_OWNER_KEY, CODEWORD_BYTES


def generate_codeword(
    owner_key: str,
    doc_id: str,
    recipient_id: str,
    length_bytes: int = CODEWORD_BYTES
) -> bytes:
    """
    Computes HMAC-SHA256(owner_key, doc_id || recipient_id) and truncates to length_bytes.
    
    Default length_bytes is 8 (64 bits).
    """
    key_bytes = owner_key.encode("utf-8")
    message = f"{doc_id}:{recipient_id}".encode("utf-8")
    
    h = hmac.new(key_bytes, message, hashlib.sha256)
    full_digest = h.digest()  # 32 bytes
    
    return full_digest[:length_bytes]


def generate_recipient_codewords(
    owner_key: str,
    doc_id: str,
    recipients: List[Dict[str, Any]],
    length_bytes: int = CODEWORD_BYTES
) -> Dict[str, Dict[str, Any]]:
    """
    Generate codewords for a list of recipients.
    
    Returns a dictionary mapping recipient_id to recipient metadata and codeword (hex and bytes).
    """
    registry = {}
    for r in recipients:
        r_id = str(r.get("id", r.get("recipient_id", "")))
        name = str(r.get("name", r_id))
        email = str(r.get("email", ""))
        
        codeword = generate_codeword(owner_key, doc_id, r_id, length_bytes)
        registry[r_id] = {
            "id": r_id,
            "name": name,
            "email": email,
            "codeword_bytes": codeword,
            "codeword_hex": codeword.hex(),
            "codeword_bits": "".join(f"{b:08b}" for b in codeword),
        }
    return registry


def verify_codeword(
    owner_key: str,
    doc_id: str,
    recipient_id: str,
    candidate_codeword: bytes
) -> bool:
    """Verifies whether candidate_codeword matches recipient's authentic codeword."""
    expected = generate_codeword(owner_key, doc_id, recipient_id, len(candidate_codeword))
    return hmac.compare_digest(expected, candidate_codeword)
