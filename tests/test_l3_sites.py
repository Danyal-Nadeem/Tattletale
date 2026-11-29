import re

import src.layers.l3_synonyms as l3
from src.layers.l3_synonyms import (
    derive_l3_site_key,
    embed_l3,
    extract_l3,
)


SAMPLE_TEXT = """
The board will begin the review on Monday. Every office can purchase new
 equipment this spring. Authors should utilize clear language in each chapter.
Safety remains essential during every field visit. The enormous archive filled
the eastern room. The chart will demonstrate the result to visitors.

Researchers obtain samples before the trial starts. The policy will require
careful review by counsel. The concept guides every planning meeting. The
difficult route delayed the evening delivery. The rapid response protected
nearby residents. Observers will notice each accurate detail. The method can
assist the new team. The editor will select one crucial example.
""" * 2


UNMARKED_TEXT = """
The complete collection attracted visitors during the exhibition. The select
committee met in the chamber after noon. The signal turned green at dusk. The
ancient keep stood above the river. The check arrived with the morning post.
The shield hung beside the entrance.
""" * 4


def test_keyed_l3_round_trip():
    bits = "101100111000101101001"
    key = derive_l3_site_key("owner-secret", "document-17")

    watermarked = embed_l3(SAMPLE_TEXT, bits, key)
    extracted = extract_l3(watermarked, key)

    assert extracted
    expected = (bits * ((len(extracted) + len(bits) - 1) // len(bits)))[:len(extracted)]
    assert extracted == expected


def test_keyed_l3_is_sensitive_to_site_key():
    bits = "101100111000101101001"
    owner_key = "owner-secret"
    watermark_key = derive_l3_site_key(owner_key, "document-17")
    watermarked = embed_l3(SAMPLE_TEXT, bits, watermark_key)
    expected = extract_l3(watermarked, watermark_key)

    different_extractions = [
        extract_l3(watermarked, derive_l3_site_key(owner_key, f"other-document-{index}"))
        for index in range(1, 8)
    ]

    assert any(extraction != expected for extraction in different_extractions)


def test_unmarked_prose_has_no_phantom_signal():
    key = derive_l3_site_key("owner-secret", "unmarked-document")
    raw_occurrences = sum(
        token.lower() in l3.WORD_TO_PAIR_IDX
        for token in re.findall(r"\b[A-Za-z]+\b", UNMARKED_TEXT)
    )

    assert len(extract_l3(UNMARKED_TEXT, key)) <= raw_occurrences * 0.4


def test_naturalness_gate_rejects_an_unnatural_variant():
    rejected = [
        not l3._passes_naturalness_gate(UNMARKED_TEXT, match, pair_index, context_key)
        for match, pair_index, context_key in l3._candidate_sites(UNMARKED_TEXT)
    ]

    assert any(rejected)


def test_synonym_table_is_large_and_every_pair_is_distinct():
    assert len(l3.SYNONYM_PAIRS) >= 120
    assert all(
        first.lower() != second.lower() and first.isalpha() and second.isalpha()
        for first, second in l3.SYNONYM_PAIRS
    )


def test_no_word_belongs_to_two_pairs():
    words = [word.lower() for pair in l3.SYNONYM_PAIRS for word in pair]

    assert len(words) == len(set(words))
    assert len(l3.WORD_TO_PAIR_IDX) == len(words)
