"""Non-blind text alignment: locating a leaked excerpt in the original and phase-locked matching."""

import pytest

from src.core.bit_stream import bytes_to_bits
from src.core.rs_codec import encode_codeword_frame
from src.core.tardos import generate_tardos_codeword
from src.layers.l1_zerowidth import embed_l1, extract_l1, strip_l1
from src.layers.l2_whitespace import embed_l2, extract_l2
from src.layers.l3_synonyms import derive_l3_site_key, embed_l3, extract_l3
from src.tracing.scoring import evaluate_attribution
from src.tracing.similarity import min_bits_for_chance_gate, phase_locked_hamming_similarity
from src.tracing.text_align import align_excerpt, lock_text_layers, normalize_text, phase_offsets
from src.attacks.text_attacks import normalize_whitespace, strip_zero_width

ORIGINAL = """The rapid development of computer systems has changed how organizations manage sensitive intelligence.
To begin securing critical documents, administrators must purchase or construct robust defensive frameworks.
When confidential records are leaked, conventional access control mechanisms frequently terminate their protection.
It is essential to demonstrate who received each copy and verify the exact point of disclosure.
Our goal is to examine the entire life cycle of digital files, utilizing multi-layer steganography to shield confidential assets.
Any attempt to alter or destroy the hidden fingerprint will signal an insider threat and assist security teams.
This comprehensive method guarantees accurate attribution, obtaining vital evidence while avoiding false accusations.
To complete the investigation, analysts observe the extracted signals and choose the most probable candidate.
We require sufficient evidence before declaring a verdict, maintaining the integrity of the judicial process."""

OWNER_KEY = "text-align-test-key"
DOC_ID = "align-doc"
IDS = ["R1", "R2", "R3"]
SITE_KEY = derive_l3_site_key(OWNER_KEY, DOC_ID)


@pytest.fixture(scope="module")
def world():
    registry, copies = {}, {}
    for r_id in IDS:
        codeword = generate_tardos_codeword(OWNER_KEY, DOC_ID, r_id)
        frame = bytes_to_bits(encode_codeword_frame(codeword))
        registry[r_id] = {
            "name": r_id,
            "codeword_bits": bytes_to_bits(codeword),
            "framed_bits": frame,
        }
        copies[r_id] = embed_l1(
            embed_l2(embed_l3(ORIGINAL, bytes_to_bits(codeword), SITE_KEY), frame), frame
        )
    return registry, copies


def _extract(text):
    return {"L1": extract_l1(text), "L2": extract_l2(text), "L3": extract_l3(text, SITE_KEY)}


def _agreement(layer, bits, offset, registry, r_id):
    template = registry[r_id]["codeword_bits" if layer == "L3" else "framed_bits"]
    return phase_locked_hamming_similarity(bits, template, offset)


def _assert_locked_exactly(excerpt, registry, r_id):
    """Every layer's recovered bits must equal the recipient's template at the computed offset."""
    extractions = _extract(excerpt)
    offsets, alignment = lock_text_layers(ORIGINAL, excerpt, extractions, registry, SITE_KEY)
    assert alignment.found, alignment.reason
    for layer in ("L1", "L2", "L3"):
        assert extractions[layer], f"{layer} carried nothing in this excerpt"
        offset = offsets[layer][r_id] if isinstance(offsets[layer], dict) else offsets[layer]
        assert _agreement(layer, extractions[layer], offset, registry, r_id) == 1.0, layer
    return alignment


def test_clean_prefix_excerpt_aligns_at_document_start(world):
    registry, copies = world
    excerpt = " ".join(copies["R1"].split(" ")[:40])
    alignment = _assert_locked_exactly(excerpt, registry, "R1")
    assert alignment.exact and alignment.start_token == 0 and alignment.l2_carriers_before == 0


@pytest.mark.parametrize("start,end", [(23, 47), (37, 80), (44, 66), (5, 19)])
def test_mid_document_excerpt_phase_locks_every_layer_for_every_recipient(world, start, end):
    registry, copies = world
    for r_id in IDS:
        excerpt = " ".join(copies[r_id].split(" ")[start:end])
        alignment = _assert_locked_exactly(excerpt, registry, r_id)
        assert alignment.start_token > 0 and alignment.l2_carriers_before > 0


def test_sanitised_excerpt_still_aligns_and_locks_l3(world):
    registry, copies = world
    words = copies["R2"].split(" ")
    excerpt = normalize_whitespace(strip_zero_width(" ".join(words[30:70])))
    assert "\u00a0" not in excerpt and extract_l1(excerpt) == ""
    extractions = _extract(excerpt)
    offsets, alignment = lock_text_layers(ORIGINAL, excerpt, extractions, registry, SITE_KEY)
    assert alignment.found and alignment.exact
    assert extractions["L1"] == "" and extractions["L2"] == ""
    assert _agreement("L3", extractions["L3"], offsets["L3"], registry, "R2") == 1.0
    assert _agreement("L3", extractions["L3"], offsets["L3"], registry, "R1") < 1.0


def test_whitespace_reflowed_excerpt_aligns(world):
    _, copies = world
    words = copies["R3"].split(" ")
    excerpt = strip_l1(" ".join(words[12:60])).replace("\u00a0", " ").replace("\n", "   \n\n  ").upper()
    alignment = align_excerpt(ORIGINAL, excerpt, SITE_KEY)
    assert alignment.found and alignment.exact


def test_typos_and_swapped_synonyms_fall_back_to_best_alignment(world):
    _, copies = world
    words = strip_l1(copies["R1"]).replace("\u00a0", " ").split(" ")
    noisy = [w + "x" if i % 5 == 0 else w for i, w in enumerate(words[10:70])]
    alignment = align_excerpt(ORIGINAL, " ".join(noisy), SITE_KEY)
    assert alignment.found and not alignment.exact
    assert 0.4 <= alignment.quality < 1.0


def test_text_from_elsewhere_is_refused(world):
    foreign = (
        "Quantum mechanics is a fundamental theory in physics that describes the physical properties "
        "of nature at the scale of atoms and subatomic particles and it has little to do with documents."
    )
    alignment = align_excerpt(ORIGINAL, foreign, SITE_KEY)
    assert not alignment.found
    assert phase_offsets(alignment, world[0]) == {}


def test_excerpt_too_short_to_locate_is_refused():
    assert not align_excerpt(ORIGINAL, "the exact point", SITE_KEY).found


def test_excerpt_occurring_twice_is_ambiguous_and_refused():
    doubled = ORIGINAL + "\n" + ORIGINAL
    excerpt = "It is essential to demonstrate who received each copy and verify the exact point"
    alignment = align_excerpt(doubled, excerpt, SITE_KEY)
    assert not alignment.found and "ambiguous" in alignment.reason


def test_normalize_text_removes_attacker_sanitisation():
    assert normalize_text("A\u200b  Quick\u00a0\u00a0BROWN\n\tfox\ufeff") == "a quick brown fox"


def test_phase_lock_sharpens_margin_over_blind_matching(world):
    registry, copies = world
    # L3 only (an attacker stripped L1 and L2) on a mid-document excerpt.
    excerpt = normalize_whitespace(strip_zero_width(" ".join(copies["R1"].split(" ")[8:62])))
    blind_layers = {"L3": extract_l3(excerpt, SITE_KEY)}
    blind = evaluate_attribution(blind_layers, registry)

    locked_layers = {"L3": extract_l3(excerpt, SITE_KEY)}
    offsets, _ = lock_text_layers(ORIGINAL, excerpt, locked_layers, registry, SITE_KEY, ("L3",))
    locked = evaluate_attribution(locked_layers, registry, phase_offsets=offsets)

    assert blind.trace_mode == "blind" and locked.trace_mode == "phase_locked"
    assert locked.layer_evidences["L3"]["alignment"] == "phase_locked"
    assert locked.verdict == "IDENTIFIED" and locked.leaker_id == "R1"
    assert locked.margin >= blind.margin


def test_phase_lock_never_loosens_the_chance_gate(world):
    """A perfect 10-bit locked match is still too weak against 3 recipients' Bonferroni gate: 3 * 2**-10 > 1e-3 (12 bits are needed)."""
    registry, copies = world
    bits = registry["R1"]["codeword_bits"][:10]
    assert min_bits_for_chance_gate(len(registry)) == 12
    result = evaluate_attribution({"L3": bits}, registry, phase_offsets={"L3": 0})
    assert result.trace_mode == "phase_locked"
    assert result.verdict == "INCONCLUSIVE" and "chance" in result.reason
    enough = registry["R1"]["codeword_bits"][:12]
    assert evaluate_attribution({"L3": enough}, registry, phase_offsets={"L3": 0}).verdict == "IDENTIFIED"


def test_wrong_phase_is_not_accepted_as_a_match(world):
    registry, _ = world
    bits = registry["R1"]["codeword_bits"][:24]
    result = evaluate_attribution({"L3": bits}, registry, phase_offsets={"L3": 5})
    assert result.verdict == "INCONCLUSIVE"


def test_unmarked_original_stays_inconclusive_when_phase_locked(world):
    registry, _ = world
    extractions = _extract(ORIGINAL)
    offsets, alignment = lock_text_layers(ORIGINAL, ORIGINAL, extractions, registry, SITE_KEY)
    assert alignment.found
    result = evaluate_attribution(extractions, registry, phase_offsets=offsets)
    assert result.verdict == "INCONCLUSIVE" and result.leaker_id is None


def test_stranger_marked_copy_stays_inconclusive_when_phase_locked(world):
    registry, _ = world
    stranger_key = derive_l3_site_key("someone-elses-key", DOC_ID)
    codeword = generate_tardos_codeword("someone-elses-key", DOC_ID, "S1")
    frame = bytes_to_bits(encode_codeword_frame(codeword))
    leak = embed_l1(embed_l2(embed_l3(ORIGINAL, bytes_to_bits(codeword), stranger_key), frame), frame)
    extractions = _extract(leak)
    offsets, alignment = lock_text_layers(ORIGINAL, leak, extractions, registry, SITE_KEY)
    assert alignment.found
    assert evaluate_attribution(extractions, registry, phase_offsets=offsets).verdict == "INCONCLUSIVE"


def test_layers_without_offsets_stay_blind(world):
    registry, copies = world
    extractions = _extract(copies["R1"])
    result = evaluate_attribution(extractions, registry, phase_offsets={"L3": 0})
    assert result.layer_evidences["L1"]["alignment"] == "blind"
    assert result.layer_evidences["L3"]["alignment"] == "phase_locked"
    assert result.trace_mode == "mixed"


def test_blind_match_pays_for_every_shift_phase_locked_does_not(world):
    """The same 14 perfectly matching bits: blind tested 208 shift hypotheses, locked tested one."""
    registry, _ = world
    bits = registry["R1"]["codeword_bits"][:14]
    blind = evaluate_attribution({"L3": bits}, registry)
    locked = evaluate_attribution({"L3": bits}, registry, phase_offsets={"L3": 0})
    assert blind.verdict == "INCONCLUSIVE" and "chance" in blind.reason
    assert locked.verdict == "IDENTIFIED" and locked.leaker_id == "R1"
