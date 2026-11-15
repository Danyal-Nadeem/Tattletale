"""
Forensic Attribution Decision & Multi-Layer Confidence Scoring.
Enforces the safety invariant: Never make a false accusation; declare 'Inconclusive'
whenever evidence is weak, margin is tight, or signals are absent.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional
from src.config import MIN_CONFIDENCE_THRESHOLD, MIN_MARGIN_THRESHOLD, LAYER_WEIGHTS
from src.tracing.similarity import compute_similarity_scores


@dataclass
class LayerEvidence:
    layer_name: str
    bits_extracted_count: int
    top_candidate_id: Optional[str]
    similarity: float
    status: str  # "STRONG", "MODERATE", "STRIPPED/ABSENT", "UNAVAILABLE"


@dataclass
class AttributionResult:
    verdict: str  # "IDENTIFIED" or "INCONCLUSIVE"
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


def evaluate_attribution(
    layer_extractions: Dict[str, str],
    recipient_registry: Dict[str, Dict[str, Any]],
    weights: Dict[str, float] = None
) -> AttributionResult:
    """
    Fuses evidence from all active layers, ranks recipients, checks margin safety,
    and returns an AttributionResult.
    """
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
    total_active_weight = 0.0

    for layer_id in ["L1", "L2", "L3", "L4"]:
        extracted_bits = layer_extractions.get(layer_id, "")
        bit_count = len(extracted_bits)
        weight = weights.get(layer_id, 0.25)

        min_bits = 4 if layer_id == "L3" else 12
        if bit_count < min_bits:
            layer_reports[layer_id] = {
                "layer_name": layer_id,
                "bits_count": bit_count,
                "status": "STRIPPED/ABSENT" if bit_count == 0 else "WEAK_SIGNAL",
                "similarity": 0.0,
                "top_match": "None",
            }
            continue

        rankings = compute_similarity_scores(extracted_bits, recipient_registry)
        top = rankings[0]
        sim = top["similarity"]

        status = "STRONG" if sim >= 0.85 else ("MODERATE" if sim >= 0.70 else "NOISE")
        layer_reports[layer_id] = {
            "layer_name": layer_id,
            "bits_count": bit_count,
            "status": status,
            "similarity": sim,
            "top_match": top["name"],
        }

        # Add weighted score for all candidates
        for cand in rankings:
            cid = cand["recipient_id"]
            candidate_fused_scores[cid] += cand["similarity"] * weight
        total_active_weight += weight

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
            candidate_rankings=candidate_rankings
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
            candidate_rankings=candidate_rankings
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
        candidate_rankings=candidate_rankings
    )
