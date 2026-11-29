"""
Forensic Attribution Decision & Multi-Layer Confidence Scoring.
Enforces the safety invariant: Never make a false accusation; declare 'Inconclusive'
whenever evidence is weak, margin is tight, or signals are absent.

When the caller supplies the document's Tardos bias vector, a Tardos accusation stage
additionally runs on the consensus word recovered from the strongest layer. It can only
*split* a verdict into COLLUSION_DETECTED (>= 2 recipients above the Tardos threshold);
it never relaxes the confidence/margin gates that guard IDENTIFIED.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Any, Mapping, Optional, Tuple, Union
from src.config import (
    CODEWORD_BITS,
    LAYER_WEIGHTS,
    MAX_CHANCE_P_VALUE,
    MIN_CONFIDENCE_THRESHOLD,
    MIN_LAYER_BALANCE,
    MIN_MARGIN_THRESHOLD,
    SINGLE_RECIPIENT_THRESHOLD,
    TARDOS_EPSILON1,
)
from src.core.tardos import tardos_accusation_scores, tardos_coalition_pair, tardos_threshold
from src.tracing.similarity import compute_phase_locked_scores, compute_similarity_scores
from src.tracing.tardos_recover import recover_consensus_bits, recover_mixed_columns


@dataclass
class LayerEvidence:
    layer_name: str
    bits_extracted_count: int
    top_candidate_id: Optional[str]
    similarity: float
    status: str  # "STRONG", "MODERATE", "STRIPPED/ABSENT", "UNAVAILABLE"


@dataclass
class AttributionResult:
    verdict: str  # "IDENTIFIED", "INCONCLUSIVE" or "COLLUSION_DETECTED"
    leaker_id: Optional[str]
    leaker_name: Optional[str]
    leaker_email: Optional[str]
    confidence_score: float
    confidence_pct: float
    margin: float
    runner_up_name: Optional[str]
    reason: str
    layer_evidences: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    candidate_rankings: List[Dict[str, Any]] = field(default_factory=list)
    suspects: List[str] = field(default_factory=list)  # [] / one id / two or more ids
    tardos_scores: List[Dict[str, Any]] = field(default_factory=list)
    trace_mode: str = "blind"  # "phase_locked", "mixed" or "blind": how the text layers were matched


def _min_bits(layer_id: str) -> int:
    return 4 if layer_id == "L3" else 12


def _run_tardos_stage(
    layer_extractions: Dict[str, str],
    recipient_registry: Dict[str, Dict[str, Any]],
    bias_vector: List[float],
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Tardos accusation on the consensus word recovered from the active layers.

    Layers are tried from most to fewest extracted bits (the first is the "primary" layer whose
    scores are reported unless another layer yields a collusion finding). On each layer's word:
      * per-recipient Tardos scores vs. Z -> two or more above Z is a collusion finding;
      * otherwise the pair likelihood-ratio test may name exactly one 2-colluder coalition.
    Because up to ``len(layers)`` recoveries are tested, both thresholds are Bonferroni-corrected
    by that count. The first layer with a finding wins. A layer is also the only place a finding
    can come from: this function never produces a single-name accusation.

    Returns (tardos_scores, suspect_ids sorted by score desc); suspects is empty without a
    finding, and both are empty when no layer carries enough bits.
    """
    layers = sorted(
        (lid for lid, bits in layer_extractions.items() if len(bits) >= _min_bits(lid)),
        key=lambda lid: len(layer_extractions[lid]),
        reverse=True,
    )
    if not layers:
        return [], []

    num_tests = len(layers)
    threshold = tardos_threshold(CODEWORD_BITS, len(recipient_registry) * num_tests, TARDOS_EPSILON1)
    primary_scores: List[Dict[str, Any]] = []
    for position, layer_id in enumerate(layers):
        y = recover_consensus_bits(layer_extractions[layer_id], CODEWORD_BITS)
        ranked = tardos_accusation_scores(y, recipient_registry, bias_vector)
        scores = [
            {
                "id": r_id,
                "name": recipient_registry[r_id]["name"],
                "score": round(score, 4),
                "above_threshold": score > threshold,
            }
            for r_id, score in ranked
        ]
        if position == 0:
            primary_scores = scores

        suspects = [s["id"] for s in scores if s["above_threshold"]]
        if len(suspects) < 2:
            mixed = recover_mixed_columns(layer_extractions[layer_id], CODEWORD_BITS)
            pair = tardos_coalition_pair(y, recipient_registry, bias_vector, num_tests, mixed)
            if pair is not None:
                order = {s["id"]: k for k, s in enumerate(scores)}
                suspects = sorted(pair, key=order.__getitem__)
        if len(suspects) >= 2:
            return scores, suspects
    return primary_scores, []


# Phase-locked layers compare against the bitstring that layer actually embeds: L3 carries the
# bare codeword (its few sites would otherwise only ever see the shared sync preamble); the
# other layers carry the full Reed-Solomon frame.
_TEMPLATE_FIELD = {"L3": "codeword_bits"}

PhaseOffsets = Mapping[str, Union[int, Mapping[str, int]]]


def _layer_offsets(
    layer_id: str,
    phase_offsets: Optional[PhaseOffsets],
    recipient_registry: Dict[str, Dict[str, Any]],
) -> Optional[Dict[str, int]]:
    """Per-recipient offsets for a layer, or None when it must be matched blind."""
    spec = phase_offsets.get(layer_id) if phase_offsets else None
    if spec is None:
        return None
    if isinstance(spec, int):
        return {r_id: spec for r_id in recipient_registry}
    if all(r_id in spec for r_id in recipient_registry):
        return {r_id: spec[r_id] for r_id in recipient_registry}
    return None


def evaluate_attribution(
    layer_extractions: Dict[str, str],
    recipient_registry: Dict[str, Dict[str, Any]],
    weights: Dict[str, float] = None,
    bias_vector: Optional[List[float]] = None,
    phase_offsets: Optional[PhaseOffsets] = None,
) -> AttributionResult:
    """
    Fuses evidence from all active layers, ranks recipients, checks margin safety,
    and returns an AttributionResult.

    ``phase_offsets`` maps a layer to the position in its repeating bitstring at which the
    extracted stream starts (an int shared by all recipients, or ``{recipient_id: int}``),
    as found by aligning the leak to the original document (``src.tracing.text_align``).
    Layers with offsets are matched phase-locked (one hypothesis per recipient, no shift
    maximisation); all others fall back to the blind cyclic match. Every gate below applies
    unchanged to both. ``trace_mode`` on the result reports which was used.

    If ``bias_vector`` (from ``tardos_bias_vector``) is given, the Tardos accusation stage
    also runs; two or more recipients above its threshold yield COLLUSION_DETECTED.
    """
    result = _evaluate_attribution(
        layer_extractions, recipient_registry, weights, bias_vector, phase_offsets
    )
    modes = {
        report["alignment"] for report in result.layer_evidences.values() if "alignment" in report
    }
    if modes == {"phase_locked"}:
        result.trace_mode = "phase_locked"
    elif "phase_locked" in modes:
        result.trace_mode = "mixed"
    return result


def _evaluate_attribution(
    layer_extractions: Dict[str, str],
    recipient_registry: Dict[str, Dict[str, Any]],
    weights: Optional[Dict[str, float]],
    bias_vector: Optional[List[float]],
    phase_offsets: Optional[PhaseOffsets],
) -> AttributionResult:
    """Gate-and-fuse body of ``evaluate_attribution``; see there for the arguments."""
    if weights is None:
        weights = LAYER_WEIGHTS

    if not recipient_registry:
        return AttributionResult(
            verdict="INCONCLUSIVE",
            leaker_id=None,
            leaker_name=None,
            leaker_email=None,
            confidence_score=0.0,
            confidence_pct=0.0,
            margin=0.0,
            runner_up_name=None,
            reason="No registered recipients to match against."
        )

    # Track layer evidence
    layer_reports: Dict[str, Dict[str, Any]] = {}
    candidate_fused_scores: Dict[str, float] = {r_id: 0.0 for r_id in recipient_registry}
    candidate_best_p: Dict[str, float] = {r_id: 1.0 for r_id in recipient_registry}
    total_active_weight = 0.0
    active_layer_count = 0

    for layer_id in ["L1", "L2", "L3", "L4"]:
        extracted_bits = layer_extractions.get(layer_id, "")
        bit_count = len(extracted_bits)
        weight = weights.get(layer_id, 0.25)

        if bit_count < _min_bits(layer_id):
            layer_reports[layer_id] = {
                "layer_name": layer_id,
                "bits_count": bit_count,
                "status": "STRIPPED/ABSENT" if bit_count == 0 else "WEAK_SIGNAL",
                "similarity": 0.0,
                "top_match": "None",
            }
            continue

        # A stream that is almost all 0s or all 1s carries no fingerprint: it is what an
        # unmarked document looks like (e.g. plain text has no non-breaking spaces, so L2
        # reads as a run of zeros). Such a stream still correlates with whichever codeword
        # happens to share that bias, which is exactly how an innocent party gets named.
        ones = extracted_bits.count("1")
        balance = min(ones, bit_count - ones) / bit_count
        if balance < MIN_LAYER_BALANCE:
            layer_reports[layer_id] = {
                "layer_name": layer_id,
                "bits_count": bit_count,
                "status": "UNINFORMATIVE",
                "similarity": 0.0,
                "top_match": "None",
            }
            continue

        offsets = _layer_offsets(layer_id, phase_offsets, recipient_registry)
        if offsets is None:
            rankings = compute_similarity_scores(extracted_bits, recipient_registry)
        else:
            rankings = compute_phase_locked_scores(
                extracted_bits, recipient_registry, offsets, _TEMPLATE_FIELD.get(layer_id, "framed_bits")
            )
        top = rankings[0]
        sim = top["similarity"]

        status = "STRONG" if sim >= 0.85 else ("MODERATE" if sim >= 0.70 else "NOISE")
        layer_reports[layer_id] = {
            "layer_name": layer_id,
            "bits_count": bit_count,
            "status": status,
            "similarity": sim,
            "top_match": top["name"],
            "alignment": "blind" if offsets is None else "phase_locked",
        }

        # A layer carrying fewer bits than one full codeword cannot pin a candidate down:
        # a short stream matches almost any codeword at some cyclic shift. Scale its weight
        # by the fraction of a codeword it actually recovered.
        evidence_weight = weight * min(1.0, bit_count / CODEWORD_BITS)

        # Add weighted score for all candidates
        for cand in rankings:
            cid = cand["recipient_id"]
            candidate_fused_scores[cid] += cand["similarity_adj"] * evidence_weight
            candidate_best_p[cid] = min(candidate_best_p[cid], cand["p_value"])
        total_active_weight += evidence_weight
        active_layer_count += 1

    if total_active_weight == 0.0:
        return AttributionResult(
            verdict="INCONCLUSIVE",
            leaker_id=None,
            leaker_name=None,
            leaker_email=None,
            confidence_score=0.0,
            confidence_pct=0.0,
            margin=0.0,
            runner_up_name=None,
            reason="No valid fingerprint signals were extracted from any layer.",
            layer_evidences=layer_reports
        )

    # Normalize fused scores
    for cid in candidate_fused_scores:
        candidate_fused_scores[cid] /= total_active_weight

    # Rank candidates by normalized fused score
    ranked = sorted(candidate_fused_scores.items(), key=lambda x: x[1], reverse=True)
    best_id, best_score = ranked[0]
    best_info = recipient_registry[best_id]

    runner_up_id, runner_up_score = (ranked[1][0], ranked[1][1]) if len(ranked) > 1 else (None, 0.0)
    runner_up_name = recipient_registry[runner_up_id]["name"] if runner_up_id else "None"
    margin = best_score - runner_up_score

    candidate_rankings = [
        {
            "recipient_id": cid,
            "name": recipient_registry[cid]["name"],
            "score": round(sc, 4),
            "score_pct": round(sc * 100, 1),
        }
        for cid, sc in ranked
    ]

    # --- Tardos accusation stage: may only split a verdict into COLLUSION_DETECTED ---
    tardos_scores: List[Dict[str, Any]] = []
    tardos_suspects: List[str] = []
    if bias_vector is not None:
        tardos_scores, tardos_suspects = _run_tardos_stage(layer_extractions, recipient_registry, bias_vector)

    if len(tardos_suspects) >= 2:
        top_id = tardos_suspects[0]
        top_info = recipient_registry[top_id]
        names = ", ".join(recipient_registry[s]["name"] for s in tardos_suspects)
        return AttributionResult(
            verdict="COLLUSION_DETECTED",
            leaker_id=top_id,
            leaker_name=top_info["name"],
            leaker_email=top_info.get("email", ""),
            confidence_score=candidate_fused_scores[top_id],
            confidence_pct=round(candidate_fused_scores[top_id] * 100, 1),
            margin=margin,
            runner_up_name=recipient_registry[tardos_suspects[1]]["name"],
            reason=(
                f"Collusion detected: {len(tardos_suspects)} recipients ({names}) jointly explain the "
                f"recovered fingerprint (Tardos accusation score / pair likelihood-ratio test, "
                f"false-accusation bound {TARDOS_EPSILON1:g})."
            ),
            layer_evidences=layer_reports,
            candidate_rankings=candidate_rankings,
            suspects=tardos_suspects,
            tardos_scores=tardos_scores,
        )

    # Statistical gate: the winning match must be implausible under the null hypothesis that
    # the extracted stream is unrelated noise. The p-value is Bonferroni-corrected for every
    # recipient tested and every layer fused, so adding recipients cannot buy an accusation.
    best_p = candidate_best_p[best_id]
    corrected_p = best_p * max(len(recipient_registry), 1) * max(active_layer_count, 1)
    if corrected_p > MAX_CHANCE_P_VALUE:
        return AttributionResult(
            verdict="INCONCLUSIVE",
            leaker_id=None,
            leaker_name=None,
            leaker_email=None,
            confidence_score=best_score,
            confidence_pct=round(best_score * 100, 1),
            margin=margin,
            runner_up_name=runner_up_name,
            reason=(
                f"Best match could plausibly arise by chance (corrected p = {corrected_p:.2e} "
                f"> {MAX_CHANCE_P_VALUE:g}); the evidence is statistically indistinguishable from noise."
            ),
            layer_evidences=layer_reports,
            candidate_rankings=candidate_rankings,
            tardos_scores=tardos_scores,
        )

    # --- Safety Checks for No False Accusations ---
    if best_score < MIN_CONFIDENCE_THRESHOLD:
        return AttributionResult(
            verdict="INCONCLUSIVE",
            leaker_id=None,
            leaker_name=None,
            leaker_email=None,
            confidence_score=best_score,
            confidence_pct=round(best_score * 100, 1),
            margin=margin,
            runner_up_name=runner_up_name,
            reason=f"Top candidate match ({round(best_score*100,1)}%) is below safety threshold ({round(MIN_CONFIDENCE_THRESHOLD*100)}%).",
            layer_evidences=layer_reports,
            candidate_rankings=candidate_rankings,
            tardos_scores=tardos_scores,
        )

    if len(ranked) == 1 and best_score < SINGLE_RECIPIENT_THRESHOLD:
        return AttributionResult(
            verdict="INCONCLUSIVE",
            leaker_id=None,
            leaker_name=None,
            leaker_email=None,
            confidence_score=best_score,
            confidence_pct=round(best_score * 100, 1),
            margin=margin,
            runner_up_name=runner_up_name,
            reason=f"Sole registered recipient matches at {round(best_score*100,1)}%, below the single-recipient threshold ({round(SINGLE_RECIPIENT_THRESHOLD*100)}%); no margin check is possible.",
            layer_evidences=layer_reports,
            candidate_rankings=candidate_rankings,
            tardos_scores=tardos_scores,
        )

    if len(ranked) > 1 and margin < MIN_MARGIN_THRESHOLD:
        return AttributionResult(
            verdict="INCONCLUSIVE",
            leaker_id=None,
            leaker_name=None,
            leaker_email=None,
            confidence_score=best_score,
            confidence_pct=round(best_score * 100, 1),
            margin=margin,
            runner_up_name=runner_up_name,
            reason=f"Ambiguous attribution: separation margin ({round(margin*100,1)}%) between top two candidates is too narrow.",
            layer_evidences=layer_reports,
            candidate_rankings=candidate_rankings,
            tardos_scores=tardos_scores,
        )

    # Positive Attribution
    return AttributionResult(
        verdict="IDENTIFIED",
        leaker_id=best_id,
        leaker_name=best_info["name"],
        leaker_email=best_info.get("email", ""),
        confidence_score=best_score,
        confidence_pct=round(best_score * 100, 1),
        margin=margin,
        runner_up_name=runner_up_name,
        reason=f"Positive identification with {round(best_score*100,1)}% multi-layer confidence and {round(margin*100,1)}% margin.",
        layer_evidences=layer_reports,
        candidate_rankings=candidate_rankings,
        suspects=[best_id],
        tardos_scores=tardos_scores,
    )
