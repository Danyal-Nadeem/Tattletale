"""
Hamming similarity, alignment, and statistical null hypothesis scoring.
"""

from typing import Dict, Any, List, Mapping
import scipy.stats as stats
from src.config import MAX_CHANCE_P_VALUE
from src.core.bit_stream import repeat_to_length

# Longest stretch of an extracted stream that is compared (performance cap, and the head of
# an excerpt is where an alignment is most trustworthy).
MAX_COMPARE_BITS = 512


def phase_locked_hamming_similarity(extracted_bits: str, template_bits: str, offset: int) -> float:
    """
    Agreement between *extracted_bits* and the repeating *template_bits* when the excerpt's
    first bit is known to sit at position ``offset`` of the template. One hypothesis, no
    maximisation over shifts. The offset must come from aligning the leaked text to the
    original document (``src/tracing/text_align.py``), never from the bits themselves.
    """
    if not extracted_bits or not template_bits:
        return 0.0
    comp_len = min(len(extracted_bits), MAX_COMPARE_BITS)
    t_len = len(template_bits)
    start = offset % t_len
    template = repeat_to_length(template_bits[start:] + template_bits[:start], comp_len)
    matches = sum(c1 == c2 for c1, c2 in zip(extracted_bits[:comp_len], template))
    return matches / comp_len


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
        # The blind match keeps the best of every cyclic shift of both templates, so the p-value
        # must pay for those hypotheses (Bonferroni). Without this a random 14-30 bit stream was
        # measured to match some shift of some recipient well enough to be named 1-6% of the time.
        shifts = len(codeword_bits) + (len(framed_bits) if framed_bits != codeword_bits else 0)
        p_val = min(1.0, binomial_p_value(matches, comp_len) * shifts)

        # Chance-corrected similarity: a random stream matches any codeword at ~50% by
        # coin-flip luck, so 0.5 is the real zero point. Without this every candidate sits
        # near 0.85 and the separation margin cannot tell the leaker from a stranger.
        adjusted = max(0.0, 2.0 * best_sim - 1.0)

        results.append({
            "recipient_id": r_id,
            "name": r_data.get("name", r_id),
            "email": r_data.get("email", ""),
            "similarity": best_sim,
            "similarity_adj": adjusted,
            "similarity_pct": round(best_sim * 100, 1),
            "p_value": p_val,
        })

    results.sort(key=lambda x: x["similarity"], reverse=True)
    return results


def compute_phase_locked_scores(
    extracted_bits: str,
    recipient_registry: Dict[str, Dict[str, Any]],
    offsets: Mapping[str, int],
    template_field: str = "framed_bits",
) -> List[Dict[str, Any]]:
    """
    Phase-locked counterpart of ``compute_similarity_scores``: every recipient is compared
    once, against ``recipient[template_field]`` (falling back to ``codeword_bits``) starting
    at that recipient's known offset. The binomial p-value therefore carries no
    shift-maximisation penalty: exactly one hypothesis per recipient was tested.
    """
    results = []
    comp_len = min(len(extracted_bits), MAX_COMPARE_BITS)
    for r_id, r_data in recipient_registry.items():
        codeword_bits = r_data.get("codeword_bits", "")
        template = r_data.get(template_field, codeword_bits) or codeword_bits
        sim = phase_locked_hamming_similarity(extracted_bits, template, offsets[r_id])
        results.append({
            "recipient_id": r_id,
            "name": r_data.get("name", r_id),
            "email": r_data.get("email", ""),
            "similarity": sim,
            "similarity_adj": max(0.0, 2.0 * sim - 1.0),
            "similarity_pct": round(sim * 100, 1),
            "p_value": binomial_p_value(int(round(sim * comp_len)), comp_len),
        })

    results.sort(key=lambda x: x["similarity"], reverse=True)
    return results


def min_bits_for_chance_gate(num_recipients: int, layers: int = 1, max_p: float = MAX_CHANCE_P_VALUE) -> int:
    """
    Smallest number of fully-agreeing, phase-locked bits whose Bonferroni-corrected p-value
    (``2**-n * num_recipients * layers``, exactly as ``evaluate_attribution`` corrects it)
    clears the chance gate. A leaked excerpt that recovers fewer bits than this can never be
    IDENTIFIED, however clean, because a stranger would match that many bits by luck.
    """
    n = 1
    while binomial_p_value(n, n) * max(num_recipients, 1) * max(layers, 1) > max_p:
        n += 1
    return n
