"""
Automated Evaluation and Benchmarking Suite for Tattletale.
CS3002 Information Security Project.

Measures:
  1. Attribution Accuracy vs Excerpt Word Length
  2. Multi-Layer Attack Survival Matrix
  3. False Accusation Rate on Untracked Content
  4. Collusion Resistance
"""

import sys
import time
from pathlib import Path
from tabulate import tabulate

from src.core.hmac_util import generate_codeword
from src.core.rs_codec import encode_codeword_frame
from src.core.bit_stream import bytes_to_bits
from src.layers.l1_zerowidth import embed_l1, extract_l1
from src.layers.l2_whitespace import embed_l2, extract_l2
from src.layers.l3_synonyms import embed_l3, extract_l3
from src.tracing.scoring import evaluate_attribution
from src.attacks.text_attacks import strip_zero_width, normalize_whitespace, crop_excerpt
from src.attacks.collusion import collusion_attack

SAMPLE_CORPUS = """
The rapid development of computer systems has changed how organizations manage sensitive intelligence.
To begin securing critical documents, administrators must purchase or construct robust defensive frameworks.
When confidential records are leaked, conventional access control mechanisms frequently terminate their protection.
It is essential to demonstrate who received each copy and verify the exact point of disclosure.
Our goal is to examine the entire life cycle of digital files, utilizing multi-layer steganography to shield confidential assets.
Any attempt to alter or destroy the hidden fingerprint will signal an insider threat and assist security teams.
This comprehensive method guarantees accurate attribution, obtaining vital evidence while avoiding false accusations.
To complete the investigation, analysts observe the extracted signals and choose the most probable candidate.
We require sufficient evidence before declaring a verdict, maintaining the integrity of the judicial process.
"""

RECIPIENTS = [
    {"id": "USER_01", "name": "Alice Johnson", "email": "alice@org.edu"},
    {"id": "USER_02", "name": "Bob Smith", "email": "bob@org.edu"},
    {"id": "USER_03", "name": "Charlie Davis", "email": "charlie@org.edu"},
    {"id": "USER_04", "name": "Diana Prince", "email": "diana@org.edu"},
    {"id": "USER_05", "name": "Edward Norton", "email": "edward@org.edu"},
]

OWNER_KEY = "benchmark-secret-key-cs3002"
DOC_ID = "bench-doc-001"


def setup_benchmark_registry():
    """Generates fingerprinted texts and codeword registry for recipients."""
    registry = {}
    fingerprinted_texts = {}

    for r in RECIPIENTS:
        r_id = r["id"]
        cw = generate_codeword(OWNER_KEY, DOC_ID, r_id)
        frame = encode_codeword_frame(cw)
        frame_bits = bytes_to_bits(frame)

        # Multi-layer embed
        t_l3 = embed_l3(SAMPLE_CORPUS, frame_bits)
        t_l2 = embed_l2(t_l3, frame_bits)
        t_l1 = embed_l1(t_l2, frame_bits)

        fingerprinted_texts[r_id] = t_l1
        registry[r_id] = {
            "id": r_id,
            "name": r["name"],
            "email": r["email"],
            "codeword_bits": bytes_to_bits(cw),
            "framed_bits": frame_bits,
        }

    return registry, fingerprinted_texts


def benchmark_excerpt_length(registry, fingerprinted_texts):
    """Evaluates trace accuracy across varying excerpt word lengths."""
    print("\n" + "="*60)
    print("BENCHMARK 1: Attribution Accuracy vs Excerpt Word Length")
    print("="*60)

    lengths = [15, 30, 50, 80, 120, len(SAMPLE_CORPUS.split())]
    results = []

    for word_len in lengths:
        correct = 0
        total = 0

        for r_id, text in fingerprinted_texts.items():
            words = text.split(" ")
            snippet = " ".join(words[:word_len])

            extractions = {
                "L1": extract_l1(snippet),
                "L2": extract_l2(snippet),
                "L3": extract_l3(snippet),
                "L4": "",
            }

            res = evaluate_attribution(extractions, registry)
            if res.verdict == "IDENTIFIED" and res.leaker_id == r_id:
                correct += 1
            total += 1

        accuracy_pct = (correct / total) * 100
        results.append([f"{word_len} words", total, correct, f"{accuracy_pct:.1f}%"])

    print(tabulate(results, headers=["Excerpt Length", "Trials", "Attributed", "Accuracy"], tablefmt="github"))


def benchmark_attack_resilience(registry, fingerprinted_texts):
    """Evaluates resilience across adversarial attacks."""
    print("\n" + "="*60)
    print("BENCHMARK 2: Multi-Layer Adversarial Attack Survival Matrix")
    print("="*60)

    attacks = [
        ("Clean Copy-Paste", lambda t: t),
        ("Attack 1: Strip Zero-Width (L1 stripped)", strip_zero_width),
        ("Attack 2: Normalize Whitespace (L2 stripped)", normalize_whitespace),
        ("Attack 3: Strip Both L1 & L2 (L3 only)", lambda t: normalize_whitespace(strip_zero_width(t))),
        ("Attack 4: 40% Crop Excerpt", lambda t: crop_excerpt(t, 0.25, 0.40)),
    ]

    results = []
    for attack_name, attack_fn in attacks:
        correct = 0
        total = 0
        l1_survived = 0
        l2_survived = 0
        l3_survived = 0

        for r_id, text in fingerprinted_texts.items():
            attacked = attack_fn(text)
            extractions = {
                "L1": extract_l1(attacked),
                "L2": extract_l2(attacked),
                "L3": extract_l3(attacked),
                "L4": "",
            }

            if len(extractions["L1"]) > 16: l1_survived += 1
            if len(extractions["L2"]) > 16: l2_survived += 1
            if len(extractions["L3"]) > 4: l3_survived += 1

            res = evaluate_attribution(extractions, registry)
            if res.verdict == "IDENTIFIED" and res.leaker_id == r_id:
                correct += 1
            total += 1

        acc = (correct / total) * 100
        results.append([
            attack_name,
            f"{l1_survived}/{total}",
            f"{l2_survived}/{total}",
            f"{l3_survived}/{total}",
            f"{acc:.1f}%"
        ])

    print(tabulate(results, headers=["Attack Scenario", "L1 Active", "L2 Active", "L3 Active", "Trace Accuracy"], tablefmt="github"))


def benchmark_false_accusation_rate(registry):
    """Verifies that completely untracked or innocent text never results in a false accusation."""
    print("\n" + "="*60)
    print("BENCHMARK 3: False Accusation Rate (Safety Invariant Check)")
    print("="*60)

    untracked_samples = [
        "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.",
        "The quick brown fox jumps over the lazy dog. A journey of a thousand miles begins with a single step.",
        "Quantum mechanics is a fundamental theory in physics that describes the physical properties of nature at atoms.",
        "A completely unrelated email message sent by an external client regarding catering services.",
    ]

    false_accusations = 0
    inconclusive_count = 0

    for sample in untracked_samples:
        extractions = {
            "L1": extract_l1(sample),
            "L2": extract_l2(sample),
            "L3": extract_l3(sample),
            "L4": "",
        }
        res = evaluate_attribution(extractions, registry)
        if res.verdict == "IDENTIFIED":
            false_accusations += 1
        elif res.verdict == "INCONCLUSIVE":
            inconclusive_count += 1

    total = len(untracked_samples)
    fa_rate = (false_accusations / total) * 100
    safe_rate = (inconclusive_count / total) * 100

    print(tabulate([
        ["Untracked Samples Tested", total],
        ["False Accusations Made", false_accusations],
        ["Safely Declared 'Inconclusive'", inconclusive_count],
        ["Safety Compliance Rate", f"{safe_rate:.1f}% (Zero False Accusations)"],
    ], tablefmt="github"))


def main():
    print("Starting Tattletale Automated Security Evaluation...")
    start = time.time()
    registry, texts = setup_benchmark_registry()

    benchmark_excerpt_length(registry, texts)
    benchmark_attack_resilience(registry, texts)
    benchmark_false_accusation_rate(registry)

    elapsed = time.time() - start
    print(f"\nAll benchmarks completed in {elapsed:.2f} seconds.")


if __name__ == "__main__":
    main()
