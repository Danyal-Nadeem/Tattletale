import math
import random

import pytest

from src.attacks.collusion import collusion_attack
from src.config import CODEWORD_BITS
from src.core.bit_stream import bytes_to_bits
from src.core.rs_codec import encode_codeword_frame
from src.core.tardos import (
    generate_tardos_codeword,
    tardos_accusation_log_lr,
    tardos_accusation_log_threshold,
    tardos_accusation_scores,
    tardos_bias_vector,
)
from src.layers.l1_zerowidth import embed_l1, extract_l1
from src.layers.l2_whitespace import embed_l2, extract_l2
from src.tracing.scoring import evaluate_attribution
from src.tracing.tardos_recover import recover_consensus_bits

OWNER_KEY = "unit-test-owner-key"
DOC_ID = "doc-tardos"
RECIPIENT_IDS = ["R1", "R2", "R3", "R4", "R5"]
VOCAB = "the quick brown fox jumps over lazy dog while analysts review security policies and controls".split()


def _sample_text(paragraphs: int = 12) -> str:
    rng = random.Random(7)
    return "\n\n".join(
        " ".join(rng.choice(VOCAB) for _ in range(rng.randint(60, 90))) + "."
        for _ in range(paragraphs)
    )


def _frame_bits(codeword: bytes) -> str:
    return bytes_to_bits(encode_codeword_frame(codeword))


def _fingerprint(text: str, owner_key: str, doc_id: str, recipient_id: str) -> str:
    frame_bits = _frame_bits(generate_tardos_codeword(owner_key, doc_id, recipient_id))
    return embed_l1(embed_l2(text, frame_bits), frame_bits)


def _registry(owner_key: str = OWNER_KEY, doc_id: str = DOC_ID):
    registry = {}
    for r_id in RECIPIENT_IDS:
        codeword = generate_tardos_codeword(owner_key, doc_id, r_id)
        registry[r_id] = {
            "id": r_id,
            "name": f"Name-{r_id}",
            "codeword_bits": bytes_to_bits(codeword),
            "framed_bits": _frame_bits(codeword),
        }
    return registry


def _layers(text: str):
    return {"L1": extract_l1(text), "L2": extract_l2(text), "L3": "", "L4": ""}


def test_codeword_deterministic_and_key_sensitive():
    a = generate_tardos_codeword(OWNER_KEY, DOC_ID, "R1")
    assert a == generate_tardos_codeword(OWNER_KEY, DOC_ID, "R1")
    assert len(a) * 8 == CODEWORD_BITS
    assert a != generate_tardos_codeword("another-owner-key", DOC_ID, "R1")
    assert a != generate_tardos_codeword(OWNER_KEY, DOC_ID, "R2")


def test_bias_vector_deterministic_and_in_open_unit_interval():
    bias = tardos_bias_vector(OWNER_KEY, DOC_ID, CODEWORD_BITS)
    assert bias == tardos_bias_vector(OWNER_KEY, DOC_ID, CODEWORD_BITS)
    assert len(bias) == CODEWORD_BITS
    assert all(0.0 < p < 1.0 for p in bias)
    assert bias != tardos_bias_vector("another-owner-key", DOC_ID, CODEWORD_BITS)


def test_clean_round_trip_recovers_exact_codeword_without_erasures():
    text = _sample_text()
    codeword = generate_tardos_codeword(OWNER_KEY, DOC_ID, "R3")
    frame_bits = bytes_to_bits(encode_codeword_frame(codeword))
    stream = extract_l1(embed_l1(text, frame_bits))

    y = recover_consensus_bits(stream, CODEWORD_BITS)
    assert y == bytes_to_bits(codeword)
    assert "?" not in y


def test_round_trip_survives_excerpt_at_unknown_phase():
    text = _sample_text()
    codeword = generate_tardos_codeword(OWNER_KEY, DOC_ID, "R3")
    frame_bits = bytes_to_bits(encode_codeword_frame(codeword))
    stream = extract_l1(embed_l1(text, frame_bits))[37:]

    assert recover_consensus_bits(stream, CODEWORD_BITS) == bytes_to_bits(codeword)


def test_accusation_scores_rank_true_recipient_first_and_ignore_erasures():
    registry = _registry()
    bias = tardos_bias_vector(OWNER_KEY, DOC_ID, CODEWORD_BITS)
    y = registry["R2"]["codeword_bits"]
    ranked = tardos_accusation_scores(y, registry, bias)
    assert ranked[0][0] == "R2"
    assert ranked[0][1] > ranked[1][1] + 2.0

    all_erased = tardos_accusation_scores("?" * CODEWORD_BITS, registry, bias)
    assert all(score == 0.0 for _, score in all_erased)


COLLUSION_TRIALS = 40
# Measured over these seeded 2-of-5 splices of a ~900-word document (6 repeats of the frame), with
# every accusation Markov-bounded at TARDOS_PAIR_EPSILON1: exact-pair catches out of 40.
#   paragraphs 17/40, sentences 17/40, halves 40/40.  Floors leave headroom for seed drift.
MIN_CATCH_RATE = {"alternate_paragraphs": 0.30, "alternate_sentences": 0.30, "halves": 0.85}


def _collusion_trial(trial: int, mode: str = "alternate_paragraphs"):
    """Seeded 2-of-5 splice with a per-trial owner key and doc id."""
    owner_key, doc_id = f"{OWNER_KEY}-{trial}", f"{DOC_ID}-{trial}"
    rng = random.Random(trial)
    colluders = tuple(sorted(rng.sample(RECIPIENT_IDS, 2)))
    text = _sample_text()
    blended = collusion_attack(
        _fingerprint(text, owner_key, doc_id, colluders[0]),
        _fingerprint(text, owner_key, doc_id, colluders[1]),
        mode=mode,
    )
    bias = tardos_bias_vector(owner_key, doc_id, CODEWORD_BITS)
    result = evaluate_attribution(_layers(blended), _registry(owner_key, doc_id), bias_vector=bias)
    return colluders, result


@pytest.mark.parametrize("mode", sorted(MIN_CATCH_RATE))
def test_collusion_catch_rate_and_no_innocent_accused_over_seeded_trials(mode):
    caught = 0
    for trial in range(COLLUSION_TRIALS):
        colluders, result = _collusion_trial(trial, mode)
        innocents = set(RECIPIENT_IDS) - set(colluders)
        # Never accuse an innocent, whatever the verdict.
        assert innocents.isdisjoint(result.suspects), (trial, colluders, result.suspects)
        if result.verdict == "COLLUSION_DETECTED":
            assert set(result.suspects) == set(colluders), (trial, colluders, result.suspects)
            assert result.leaker_id in colluders
            caught += 1
    assert caught / COLLUSION_TRIALS >= MIN_CATCH_RATE[mode], f"{mode}: caught {caught}/{COLLUSION_TRIALS}"


def test_seeded_two_colluder_catch_names_both_and_no_innocent():
    caught = [(t, *_collusion_trial(t)) for t in range(COLLUSION_TRIALS)]
    caught = [(t, c, r) for t, c, r in caught if r.verdict == "COLLUSION_DETECTED"]
    assert caught, "no seeded trial was detected"
    _, colluders, result = caught[0]
    assert set(result.suspects) == set(colluders)
    assert len(result.suspects) == 2
    assert set(result.suspects).isdisjoint(set(RECIPIENT_IDS) - set(colluders))
    assert all(s["above_threshold"] is False or s["id"] in result.suspects for s in result.tardos_scores)


def test_short_document_with_a_single_frame_read_still_recovers_the_codeword():
    # A ~135-word document carries about 126 whitespace bits, under one 144-bit frame: every
    # column has at most one observation, and demanding two would erase the whole word.
    leaked = _fingerprint(_sample_text(paragraphs=2), OWNER_KEY, DOC_ID, "R3")
    stream = extract_l2(leaked)[:126]
    assert len(stream) < 144
    y = recover_consensus_bits(stream, CODEWORD_BITS)
    assert y == bytes_to_bits(generate_tardos_codeword(OWNER_KEY, DOC_ID, "R3"))


def _flip_whitespace(text: str, count: int, rng: random.Random) -> str:
    """Toggle ``count`` random space / NBSP characters (a noisy whitespace-normalisation attack)."""
    sites = [i for i, ch in enumerate(text) if ch in " \u00a0"]
    chars = list(text)
    for i in rng.sample(sites, count):
        chars[i] = " " if chars[i] == "\u00a0" else "\u00a0"
    return "".join(chars)


def test_noisy_single_leak_never_accuses_an_innocent_bystander():
    # A joint pair statistic named "leaker + whichever innocent matched the flipped positions"
    # (up to 14% of 1-2-flip copies of a short document); the per-recipient test must not.
    rng = random.Random(11)
    for trial in range(10):
        owner_key, doc_id = f"{OWNER_KEY}-{trial}", f"{DOC_ID}-{trial}"
        leaker = RECIPIENT_IDS[trial % len(RECIPIENT_IDS)]
        bias = tardos_bias_vector(owner_key, doc_id, CODEWORD_BITS)
        registry = _registry(owner_key, doc_id)
        clean = _fingerprint(_sample_text(paragraphs=2), owner_key, doc_id, leaker)
        for flips in (1, 2, 3, 6):
            noisy = _flip_whitespace(clean, flips, rng)
            result = evaluate_attribution(_layers(noisy), registry, bias_vector=bias)
            assert result.verdict != "COLLUSION_DETECTED", (trial, flips, result.suspects)
            assert set(result.suspects) <= {leaker}, (trial, flips, result.suspects)


def test_accusation_log_lr_is_null_calibrated_and_flags_a_dominant_splice_source():
    registry = _registry()
    bias = tardos_bias_vector(OWNER_KEY, DOC_ID, CODEWORD_BITS)
    threshold = tardos_accusation_log_threshold(len(registry), 1, 1e-3)
    bits = {r: info["codeword_bits"] for r, info in registry.items()}
    # y = R1 for the first 40 positions, R2 for the rest; R3..R5 are innocent bystanders.
    y = bits["R1"][:40] + bits["R2"][40:]
    scores = tardos_accusation_log_lr(y, registry, bias)
    assert scores["R1"] >= threshold
    assert all(scores[r] < threshold for r in ("R3", "R4", "R5"))
    assert all(math.isfinite(v) for v in scores.values())
    # A word that no recipient explains is explained by no innocent either.
    rng = random.Random(5)
    for _ in range(50):
        noise = "".join(rng.choice("01") for _ in range(CODEWORD_BITS))
        assert max(tardos_accusation_log_lr(noise, registry, bias).values()) < threshold


def test_single_leaker_on_real_pipeline_is_identified_and_never_collusion():
    for trial in range(10):
        owner_key, doc_id = f"{OWNER_KEY}-{trial}", f"{DOC_ID}-{trial}"
        leaker = RECIPIENT_IDS[trial % len(RECIPIENT_IDS)]
        leaked = _fingerprint(_sample_text(), owner_key, doc_id, leaker)
        bias = tardos_bias_vector(owner_key, doc_id, CODEWORD_BITS)
        result = evaluate_attribution(_layers(leaked), _registry(owner_key, doc_id), bias_vector=bias)
        assert result.verdict == "IDENTIFIED", (trial, result.reason)
        assert result.suspects == [leaker]


def test_without_bias_vector_tardos_stage_is_skipped():
    leaked = _fingerprint(_sample_text(), OWNER_KEY, DOC_ID, "R2")
    result = evaluate_attribution(_layers(leaked), _registry())
    assert result.tardos_scores == []
    assert result.suspects == [result.leaker_id] == ["R2"]


def test_sole_recipient_needs_higher_threshold():
    codeword_bits = "10110010" * 8
    registry = {"U1": {"id": "U1", "name": "Alice", "codeword_bits": codeword_bits}}
    # ~75% similarity: above the generic 0.68 floor but below the 0.80 single-recipient floor
    noisy = "".join(b if i % 4 else ("0" if b == "1" else "1") for i, b in enumerate(codeword_bits * 3))
    result = evaluate_attribution({"L1": noisy, "L2": "", "L3": "", "L4": ""}, registry)
    assert result.verdict == "INCONCLUSIVE"
    assert result.suspects == []


def test_sentence_and_halves_attacks_really_splice_both_copies():
    text_a = "A one. A two.\n\nA three. A four."
    text_b = "B one. B two.\n\nB three. B four."
    sentences = collusion_attack(text_a, text_b, mode="alternate_sentences")
    assert sentences == "A one. B two.\n\nA three. B four."
    halves = collusion_attack(text_a, text_b, mode="halves")
    assert halves == "A one. A two.\n\nB three. B four."
    # Sentence splicing must also work through zero-width/NBSP whitespace of a fingerprinted copy.
    fp_a = _fingerprint(_sample_text(paragraphs=2), OWNER_KEY, DOC_ID, "R1")
    fp_b = _fingerprint(_sample_text(paragraphs=2), OWNER_KEY, DOC_ID, "R2")
    spliced = collusion_attack(fp_a, fp_b, mode="alternate_sentences")
    assert spliced not in (fp_a, fp_b)
