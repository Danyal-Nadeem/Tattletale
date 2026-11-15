"""
Hamming similarity, alignment, and statistical null hypothesis scoring.
"""

from typing import Dict, Any, List
import scipy.stats as stats
from src.core.bit_stream import repeat_to_length


def max_cyclic_hamming_similarity(extracted_bits: str, codeword_bits: str) -> float:
    """
    Computes maximum Hamming similarity across all possible cyclic phase shifts.
    Handles excerpt offsets when the leak starts at an arbitrary point in the document.
    """
    if not extracted_bits or not codeword_bits:
        return 0.0

    c_len = len(codeword_bits)
    e_len = len(extracted_bits)
    comp_len = min(e_len, 512)  # Cap comparison window for performance
    target_snippet = extracted_bits[:comp_len]

    best_sim = 0.0

    # Test all possible starting phases of the repeated codeword
    for shift in range(c_len):
        shifted_codeword = codeword_bits[shift:] + codeword_bits[:shift]
        template = repeat_to_length(shifted_codeword, comp_len)
        matches = sum(c1 == c2 for c1, c2 in zip(target_snippet, template))
        sim = matches / comp_len
        if sim > best_sim:
            best_sim = sim
            if best_sim == 1.0:
                break

    return best_sim


def binomial_p_value(matches: int, total_trials: int, p_null: float = 0.5) -> float:
    """
    Computes one-tailed p-value: probability of observing >= matches by pure chance
    under the null hypothesis of unbiased coin flips (p=0.5).
    """
    if total_trials <= 0:
        return 1.0
    return float(stats.binom.sf(matches - 1, total_trials, p_null))


def compute_similarity_scores(
    extracted_bits: str,
    recipient_registry: Dict[str, Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """
    Compares an extracted bitstream against all registered recipients.
    Returns ranked candidate list sorted by similarity descending.
    """
    results = []

    for r_id, r_data in recipient_registry.items():
        codeword_bits = r_data.get("codeword_bits", "")
        # Also check against RS framed bits if available
        framed_bits = r_data.get("framed_bits", codeword_bits)

        sim_raw = max_cyclic_hamming_similarity(extracted_bits, codeword_bits)
        sim_framed = max_cyclic_hamming_similarity(extracted_bits, framed_bits)
        best_sim = max(sim_raw, sim_framed)

        comp_len = min(len(extracted_bits), len(codeword_bits) * 4)
        matches = int(best_sim * comp_len)
        p_val = binomial_p_value(matches, comp_len)

        results.append({
            "recipient_id": r_id,
            "name": r_data.get("name", r_id),
            "email": r_data.get("email", ""),
            "similarity": best_sim,
            "similarity_pct": round(best_sim * 100, 1),
            "p_value": p_val,
        })

    results.sort(key=lambda x: x["similarity"], reverse=True)
    return results
