"""Reproducible Tattletale evaluation harness.

Run ``python -m eval.benchmark --emit-markdown EVALUATION.md`` to regenerate the
measured tables in the evaluation report.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time

import numpy as np
import pymupdf
from PIL import Image
from tabulate import tabulate

from src.attacks.collusion import collusion_attack
from src.attacks.image_attacks import (
    add_gaussian_noise,
    crop_image_attack,
    jpeg_compression_attack,
    rescale_image_attack,
    simulate_perspective_skew,
)
from src.attacks.text_attacks import (
    crop_excerpt,
    inject_typos,
    normalize_whitespace,
    strip_zero_width,
)
from src.core.bit_stream import bytes_to_bits
from src.core.rs_codec import encode_codeword_frame
from src.core.tardos import generate_tardos_codeword, tardos_bias_vector
from src.layers.l1_zerowidth import embed_l1, extract_l1
from src.layers.l2_whitespace import embed_l2, extract_l2
from src.layers.l3_synonyms import count_l3_capacity, derive_l3_site_key, embed_l3, extract_l3
from src.layers.l4_dct_pdf import create_base_pdf, embed_l4_pdf, extract_l4_image
from src.tracing.image_align import extract_text_and_watermark_from_image
from src.tracing.scoring import evaluate_attribution
from src.tracing.similarity import compute_phase_locked_scores, compute_similarity_scores, min_bits_for_chance_gate
from src.tracing.text_align import lock_text_layers

RNG_SEED = 20261129
OWNER_KEY = "benchmark-secret-key-cs3002"
DOC_ID = "bench-doc-001"

SAMPLE_CORPUS = """The rapid development of computer systems has changed how organizations manage sensitive intelligence.
To begin securing critical documents, administrators must purchase or construct robust defensive frameworks.
When confidential records are leaked, conventional access control mechanisms frequently terminate their protection.
It is essential to demonstrate who received each copy and verify the exact point of disclosure.
Our goal is to examine the entire life cycle of digital files, utilizing multi-layer steganography to shield confidential assets.
Any attempt to alter or destroy the hidden fingerprint will signal an insider threat and assist security teams.
This comprehensive method guarantees accurate attribution, obtaining vital evidence while avoiding false accusations.
To complete the investigation, analysts observe the extracted signals and choose the most probable candidate.
We require sufficient evidence before declaring a verdict, maintaining the integrity of the judicial process."""

RECIPIENTS = [
    {"id": "USER_01", "name": "Alice Johnson", "email": "alice@org.edu"},
    {"id": "USER_02", "name": "Bob Smith", "email": "bob@org.edu"},
    {"id": "USER_03", "name": "Charlie Davis", "email": "charlie@org.edu"},
    {"id": "USER_04", "name": "Diana Prince", "email": "diana@org.edu"},
    {"id": "USER_05", "name": "Edward Norton", "email": "edward@org.edu"},
]


def seed_random_sources() -> None:
    """Make every stochastic benchmark input reproducible."""
    random.seed(RNG_SEED)
    np.random.seed(RNG_SEED)


def setup_benchmark_registry(
    corpus: str = None,
) -> tuple[dict[str, dict[str, str]], dict[str, str], bytes]:
    """Build a five-recipient Tardos registry and its text-carrier copies."""
    corpus = SAMPLE_CORPUS if corpus is None else corpus
    registry: dict[str, dict[str, str]] = {}
    fingerprinted_texts: dict[str, str] = {}
    site_key = derive_l3_site_key(OWNER_KEY, DOC_ID)

    for recipient in RECIPIENTS:
        recipient_id = recipient["id"]
        codeword = generate_tardos_codeword(OWNER_KEY, DOC_ID, recipient_id)
        frame_bits = bytes_to_bits(encode_codeword_frame(codeword))
        semantic_copy = embed_l3(corpus, bytes_to_bits(codeword), site_key)
        whitespace_copy = embed_l2(semantic_copy, frame_bits)
        fingerprinted_texts[recipient_id] = embed_l1(whitespace_copy, frame_bits)
        registry[recipient_id] = {
            "id": recipient_id,
            "name": recipient["name"],
            "email": recipient["email"],
            "codeword_bits": bytes_to_bits(codeword),
            "framed_bits": frame_bits,
        }

    return registry, fingerprinted_texts, site_key


MATCH_LOCKED = "Phase-locked"
MATCH_BLIND = "Blind"
EXCERPT_HEADERS = ["Excerpt length", "Matching", "Trials", "Correct", "Accuracy"]
TEXT_ATTACK_HEADERS = ["Attack", "Matching", "L1 active", "L2 active", "L3 active", "L4", "Accuracy"]
RETYPING_HEADERS = ["Character error rate", "Matching", "Trials", "Correct", "Accuracy"]
SPARSE_HEADERS = ["Excerpt", "Matching", "Mean L3 bits", "Identified", "Median corrected p", "Mean margin"]
FLOOR_HEADERS = ["Recipients", "Min L3 sites for IDENTIFIED", "Benchmark corpus enough?"]


def matching_label(locked: bool) -> str:
    return MATCH_LOCKED if locked else MATCH_BLIND


def extract_text_layers(text: str, site_key: bytes) -> dict[str, str]:
    """Extract the applicable text layers; L4 is absent from this carrier."""
    return {
        "L1": extract_l1(text),
        "L2": extract_l2(text),
        "L3": extract_l3(text, site_key),
    }


def trace_text(
    text: str,
    registry: dict[str, dict[str, str]],
    site_key: bytes,
    locked: bool = True,
) -> object:
    """
    The product text path: extract L1-L3, locate the text in the original, attribute.
    ``locked=False`` skips the alignment and forces the blind cyclic match, for comparison.
    An excerpt that cannot be located falls back to blind matching on its own.
    """
    extractions = extract_text_layers(text, site_key)
    offsets = {}
    if locked:
        offsets, _ = lock_text_layers(SAMPLE_CORPUS, text, extractions, registry, site_key)
    return evaluate_attribution(extractions, registry, phase_offsets=offsets)


def is_correct(result: object, recipient_id: str) -> bool:
    return getattr(result, "verdict") == "IDENTIFIED" and getattr(result, "leaker_id") == recipient_id


def benchmark_excerpt_length(
    registry: dict[str, dict[str, str]],
    fingerprinted_texts: dict[str, str],
    site_key: bytes,
) -> list[list[object]]:
    """Measure attribution accuracy for excerpts from 15 words to the full copy."""
    rows: list[list[object]] = []
    lengths = [15, 30, 50, 80, 120, len(SAMPLE_CORPUS.split())]

    for word_count in lengths:
        for locked in (True, False):
            correct = 0
            for recipient_id, text in fingerprinted_texts.items():
                excerpt = " ".join(text.split(" ")[:word_count])
                correct += int(is_correct(trace_text(excerpt, registry, site_key, locked), recipient_id))
            total = len(fingerprinted_texts)
            rows.append([f"{word_count} words", matching_label(locked), total, correct, f"{correct / total:.1%}"])

    print("\nBENCHMARK 1: Attribution Accuracy vs. Excerpt Length")
    print(tabulate(rows, headers=EXCERPT_HEADERS, tablefmt="github"))
    return rows


def benchmark_attack_resilience(
    registry: dict[str, dict[str, str]],
    fingerprinted_texts: dict[str, str],
    site_key: bytes,
) -> list[list[object]]:
    """Measure text-carrier attacks, explicitly reporting L4 as inapplicable."""
    both = lambda text: normalize_whitespace(strip_zero_width(text))
    crop = lambda text: crop_excerpt(text, 0.25, 0.40)
    attacks = [
        ("Clean Copy-Paste", lambda text: text, True),
        ("Attack 1: Strip Zero-Width", strip_zero_width, True),
        ("Attack 2: Normalize Whitespace", normalize_whitespace, True),
        ("Attack 3: Strip Both L1 & L2", both, True),
        ("Attack 4: 40% Crop Excerpt", crop, True),
        ("Attack 3: Strip Both L1 & L2 (blind)", both, False),
        ("Attack 4: 40% Crop Excerpt (blind)", crop, False),
    ]
    rows: list[list[object]] = []

    for attack_name, attack, locked in attacks:
        survived = {"L1": 0, "L2": 0, "L3": 0}
        correct = 0
        for recipient_id, text in fingerprinted_texts.items():
            attacked = attack(text)
            extractions = extract_text_layers(attacked, site_key)
            survived["L1"] += int(bool(extractions["L1"]))
            survived["L2"] += int(bool(extractions["L2"]))
            survived["L3"] += int(bool(extractions["L3"]))
            correct += int(is_correct(trace_text(attacked, registry, site_key, locked), recipient_id))
        total = len(fingerprinted_texts)
        rows.append([
            attack_name,
            matching_label(locked),
            f"{survived['L1']}/{total}",
            f"{survived['L2']}/{total}",
            f"{survived['L3']}/{total}",
            "N/A (text carrier)",
            f"{correct / total:.1%}",
        ])

    print("\nBENCHMARK 2A: Text Attack Resilience")
    print(tabulate(rows, headers=TEXT_ATTACK_HEADERS, tablefmt="github"))
    return rows


def benchmark_sparse_carrier(
    registry: dict[str, dict[str, str]],
    fingerprinted_texts: dict[str, str],
    site_key: bytes,
) -> list[list[object]]:
    """
    Attack 3 leaves only L3, a sparse carrier (one bit per synonym site). Mid-document excerpts
    of growing length are traced phase-locked and blind. The blind match maximises over every
    cyclic shift, so every recipient scores well at some shift and the margin collapses; the
    phase-locked match tests one hypothesis per recipient. The corrected p is the winning
    candidate's binomial p times the recipient count, as ``evaluate_attribution`` gates it.
    """
    rows: list[list[object]] = []
    full = len(SAMPLE_CORPUS.split())
    for word_count in (20, 30, 45, 60, 80, full):
        for locked in (True, False):
            bit_counts: list[int] = []
            p_values: list[float] = []
            margins: list[float] = []
            correct = 0
            for recipient_id, text in fingerprinted_texts.items():
                words = text.split(" ")
                piece = words if word_count == full else words[12:12 + word_count]
                excerpt = normalize_whitespace(strip_zero_width(" ".join(piece)))
                extractions = {"L3": extract_l3(excerpt, site_key)}
                offsets = {}
                if locked:
                    offsets, _ = lock_text_layers(SAMPLE_CORPUS, excerpt, extractions, registry, site_key, ("L3",))
                bits = extractions["L3"]
                result = evaluate_attribution(extractions, registry, phase_offsets=offsets)
                if len(bits) >= 4:
                    if "L3" in offsets:
                        ranked = compute_phase_locked_scores(
                            bits, registry, {r: offsets["L3"] for r in registry}, "codeword_bits"
                        )
                    else:
                        ranked = compute_similarity_scores(bits, registry)
                    p_values.append(ranked[0]["p_value"] * len(registry))
                else:
                    p_values.append(1.0)
                bit_counts.append(len(bits))
                margins.append(result.margin)
                correct += int(is_correct(result, recipient_id))
            total = len(fingerprinted_texts)
            rows.append([
                f"{word_count} words" if word_count != full else f"full copy ({full} words)",
                matching_label(locked),
                f"{statistics.mean(bit_counts):.1f}",
                f"{correct}/{total}",
                f"{statistics.median(p_values):.2e}",
                f"{statistics.mean(margins):.1%}",
            ])

    print("\nBENCHMARK 2C: Sparse Carrier (L1 and L2 stripped, L3 only)")
    print(tabulate(rows, headers=SPARSE_HEADERS, tablefmt="github"))
    return rows


def benchmark_capacity_floor(site_key: bytes) -> list[list[object]]:
    """
    Minimum L3 sites that can ever yield IDENTIFIED. Phase-locking sharpens evidence but cannot
    create it: k perfectly matching bits give 2^-k x recipients, which must reach 1e-3.
    """
    sites = count_l3_capacity(SAMPLE_CORPUS, site_key)
    rows = [
        [n, min_bits_for_chance_gate(n), "yes" if sites >= min_bits_for_chance_gate(n) else "no"]
        for n in (2, 3, 5, 10, 20, 100)
    ]

    print(f"\nBENCHMARK 2D: L3 Capacity Floor (benchmark corpus holds {sites} usable L3 sites)")
    print(tabulate(rows, headers=FLOOR_HEADERS, tablefmt="github"))
    return rows


def render_pdf_page(pdf_path: Path) -> np.ndarray:
    """Render the first PDF page at the same resolution used by L4 embedding."""
    document = pymupdf.open(pdf_path)
    try:
        pixmap = document[0].get_pixmap(dpi=150)
        return np.array(Image.frombytes("RGB", [pixmap.width, pixmap.height], pixmap.samples))
    finally:
        document.close()


def ocr_available() -> bool:
    """Return whether both the Python package and Tesseract executable are usable."""
    try:
        import pytesseract

        pytesseract.get_tesseract_version()
    except (ImportError, OSError, RuntimeError):
        return False
    return True


def benchmark_image_resilience(
    registry: dict[str, dict[str, str]],
    site_key: bytes,
) -> list[list[object]]:
    """Round-trip a fingerprinted PDF through real L4 image attacks."""
    image_attacks = [
        ("Clean PDF render", lambda image: image),
        ("JPEG quality 90%", lambda image: jpeg_compression_attack(image, 90)),
        ("JPEG quality 50%", lambda image: jpeg_compression_attack(image, 50)),
        ("Attack 5: Lossy JPEG (Quality 25%)", lambda image: jpeg_compression_attack(image, 25)),
        ("Rescale 50%", lambda image: rescale_image_attack(image, 0.5)),
        ("Rescale 200%", lambda image: rescale_image_attack(image, 2.0)),
        ("Crop 20%", lambda image: crop_image_attack(image, 0.20)),
        ("Gaussian noise", add_gaussian_noise),
        ("Perspective skew", simulate_perspective_skew),
    ]
    rows: list[list[object]] = []
    recipient = RECIPIENTS[0]
    codeword = generate_tardos_codeword(OWNER_KEY, DOC_ID, recipient["id"])
    frame_bits = bytes_to_bits(encode_codeword_frame(codeword))
    semantic_body = embed_l3(SAMPLE_CORPUS, bytes_to_bits(codeword), site_key)

    with tempfile.TemporaryDirectory(prefix="tattletale-eval-") as temp_dir:
        base_pdf = Path(temp_dir) / "base.pdf"
        marked_pdf = Path(temp_dir) / "watermarked.pdf"
        create_base_pdf(base_pdf, "Evaluation Copy", semantic_body, recipient["name"])
        embed_l4_pdf(base_pdf, marked_pdf, frame_bits)
        rendered = render_pdf_page(marked_pdf)

        for attack_name, attack in image_attacks:
            attacked = attack(rendered)
            if attack_name == "Perspective skew":
                blind_bits = extract_l4_image(attacked)
                blind_result = evaluate_attribution({"L4": blind_bits}, registry)
                rows.append([
                    f"{attack_name} (blind)",
                    "Blind",
                    len(blind_bits),
                    blind_result.verdict,
                    f"{blind_result.confidence_pct:.1f}%",
                ])

            extraction = extract_text_and_watermark_from_image(attacked, rendered, site_key)
            bits = extraction["L4"]
            result = evaluate_attribution({"L4": bits}, registry)
            alignment_mode = "Reference-aligned" if extraction["is_aligned"] else "Reference fallback (blind)"
            rows.append([attack_name, alignment_mode, len(bits), result.verdict, f"{result.confidence_pct:.1f}%"])

        if ocr_available():
            import pytesseract

            ocr_text = pytesseract.image_to_string(Image.fromarray(rendered))
            result = evaluate_attribution({"L3": extract_l3(ocr_text, site_key)}, registry)
            rows.append(["OCR text recovery", "N/A", "N/A (L3)", result.verdict, f"{result.confidence_pct:.1f}%"])
        else:
            rows.append(["OCR text recovery", "N/A", "SKIPPED (tesseract missing)", "SKIPPED", "SKIPPED"])

    print("\nBENCHMARK 2B: L4 PDF/Image Resilience")
    print(tabulate(rows, headers=["Attack", "Extraction", "L4 bits", "Verdict", "Confidence"], tablefmt="github"))
    return rows


def benchmark_retyping(
    registry: dict[str, dict[str, str]],
    fingerprinted_texts: dict[str, str],
    site_key: bytes,
) -> list[list[object]]:
    """Measure attribution after deterministic retyping/OCR-like character noise."""
    rows: list[list[object]] = []
    for rate in (0.02, 0.05, 0.10):
        for locked in (True, False):
            correct = 0
            for index, (recipient_id, text) in enumerate(fingerprinted_texts.items()):
                retyped = inject_typos(text, error_rate=rate, seed=RNG_SEED + index)
                result = trace_text(retyped, registry, site_key, locked)
                correct += int(is_correct(result, recipient_id))
            total = len(fingerprinted_texts)
            rows.append([f"{rate:.0%}", matching_label(locked), total, correct, f"{correct / total:.1%}"])

    print("\nBENCHMARK 3: Retyping/OCR-Noise Resilience")
    print(tabulate(rows, headers=RETYPING_HEADERS, tablefmt="github"))
    return rows


def benchmark_false_accusation_rate(
    registry: dict[str, dict[str, str]],
    site_key: bytes,
) -> list[list[object]]:
    """
    Measure the invariant that untracked text produces no named recipient, both for text that
    cannot be located in the original (blind fallback) and for text that can (phase-locked):
    the unmarked original itself, and a copy fingerprinted by a different owner.
    """
    stranger_key = derive_l3_site_key("a-different-owner-key", DOC_ID)
    stranger_codeword = generate_tardos_codeword("a-different-owner-key", DOC_ID, "OUTSIDER")
    stranger_frame = bytes_to_bits(encode_codeword_frame(stranger_codeword))
    stranger_copy = embed_l1(
        embed_l2(embed_l3(SAMPLE_CORPUS, bytes_to_bits(stranger_codeword), stranger_key), stranger_frame),
        stranger_frame,
    )
    samples = [
        "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.",
        "The quick brown fox jumps over the lazy dog. A journey of a thousand miles begins with a single step.",
        "Quantum mechanics is a fundamental theory in physics that describes the physical properties of nature at atoms.",
        "A completely unrelated email message sent by an external client regarding catering services.",
        SAMPLE_CORPUS,
        stranger_copy,
    ]
    results = [trace_text(sample, registry, site_key) for sample in samples]
    false_accusations = sum(result.verdict == "IDENTIFIED" for result in results)
    inconclusive = sum(result.verdict == "INCONCLUSIVE" for result in results)
    rows = [
        ["Untracked samples tested", len(samples)],
        ["  of which located in the original (phase-locked)", sum(r.trace_mode != "blind" for r in results)],
        ["False accusations", false_accusations],
        ["Safely inconclusive", inconclusive],
        ["False accusation rate", f"{false_accusations / len(samples):.1%}"],
    ]

    print("\nBENCHMARK 4: False-Accusation Safety")
    print(tabulate(rows, tablefmt="github"))
    return rows


def benchmark_collusion(
    registry: dict[str, dict[str, str]],
    fingerprinted_texts: dict[str, str],
    site_key: bytes,
    corpus_label: str = "135 words",
) -> list[list[object]]:
    """Measure multi-suspect Tardos attribution for two- and three-party blends."""
    rows: list[list[object]] = []
    modes = {
        "paragraphs": "alternate_paragraphs",
        "sentences": "alternate_sentences",
        "halves": "halves",
    }
    bias_vector = tardos_bias_vector(OWNER_KEY, DOC_ID, 64)
    paragraph_texts = {recipient_id: text.replace("\n", "\n\n") for recipient_id, text in fingerprinted_texts.items()}


    for mode_name, attack_mode in modes.items():
        for colluder_count in (2, 3):
            trials = 0
            full_catches = 0
            partial_catches = 0
            innocent_accusations = 0
            verdicts: Counter[str] = Counter()
            for colluders in combinations(paragraph_texts, colluder_count):
                blended = collusion_attack(
                    paragraph_texts[colluders[0]], paragraph_texts[colluders[1]], attack_mode
                )
                if colluder_count == 3:
                    blended = collusion_attack(blended, paragraph_texts[colluders[2]], attack_mode)
                result = evaluate_attribution(
                    extract_text_layers(blended, site_key), registry, bias_vector=bias_vector
                )
                suspects = set(result.suspects)
                colluder_set = set(colluders)
                trials += 1
                full_catches += int(colluder_set.issubset(suspects))
                partial_catches += int(bool(colluder_set & suspects))
                innocent_accusations += int(bool(suspects - colluder_set))
                verdicts[result.verdict] += 1
            rows.append([
                corpus_label,
                mode_name,
                f"{colluder_count}-party",
                trials,
                f"{full_catches / trials:.1%}",
                f"{partial_catches / trials:.1%}",
                innocent_accusations,
                ", ".join(f"{verdict}: {count}" for verdict, count in sorted(verdicts.items())),
            ])

    return rows


COLLUSION_HEADERS = [
    "Carrier length", "Blend", "Colluders", "Trials",
    "All caught", "At least one", "Innocent accused", "Verdicts",
]


def benchmark_collusion_all() -> list[list[object]]:
    """
    Collusion resistance on two carrier lengths.

    A 64-bit codeword is carried as a 144-bit Reed-Solomon frame. The short corpus holds
    fewer bits than one frame, so every codeword position is observed at most once and a
    splice leaves nothing to vote on. The long corpus repeats the frame several times,
    which is what the accusation statistic needs. Both are reported: short is the honest
    floor, long is the operating point.
    """
    short_registry, short_texts, short_key = setup_benchmark_registry()
    rows = benchmark_collusion(short_registry, short_texts, short_key, "135 words")

    long_corpus = "\n".join([SAMPLE_CORPUS] * 6)
    long_registry, long_texts, long_key = setup_benchmark_registry(long_corpus)
    rows += benchmark_collusion(
        long_registry, long_texts, long_key, f"{len(long_corpus.split())} words"
    )

    print("\nBENCHMARK 5: Collusion Resistance")
    print(tabulate(rows, headers=COLLUSION_HEADERS, tablefmt="github"))
    return rows


def markdown_table(rows: list[list[object]], headers: list[str]) -> str:
    return tabulate(rows, headers=headers, tablefmt="github")


def git_commit() -> str:
    """Return the current revision when this checkout has Git metadata."""
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unavailable"


def build_markdown_report(
    excerpt_rows: list[list[object]],
    text_attack_rows: list[list[object]],
    sparse_rows: list[list[object]],
    floor_rows: list[list[object]],
    image_attack_rows: list[list[object]],
    retyping_rows: list[list[object]],
    safety_rows: list[list[object]],
    collusion_rows: list[list[object]],
) -> str:
    """Render every empirical table from results returned by this invocation."""
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return f"""# Tattletale Security Analysis & Performance Evaluation Report

## 1. Executive Summary

This report is generated by `python -m eval.benchmark --emit-markdown EVALUATION.md`.
It measures text attribution, text and rendered-PDF attack resilience, retyping noise,
false accusations, and collusion detection for the fixed five-recipient benchmark corpus.

## 2. Experimental Methodology

Each recipient receives a deterministic Tardos codeword for the same document identifier.
The text path embeds L1, L2, and keyed L3 evidence; the image path creates a PDF, embeds
L4, renders its first page, then attacks the rendered image. Text-only rows report L4 as
`N/A (text carrier)` rather than treating it as a failed layer. OCR is measured only when
both `pytesseract` and its Tesseract binary are available.

## 3. Empirical Results

### 3.1 Attribution Accuracy vs. Excerpt Word Length

{markdown_table(excerpt_rows, EXCERPT_HEADERS)}

### 3.2 Adversarial Attack Survival Matrix

#### Text carriers

{markdown_table(text_attack_rows, TEXT_ATTACK_HEADERS)}

Text rows are traced *phase-locked* (the leak is located in the owner's original document, so
each recovered bit is compared at its known codeword position); rows labelled *(blind)* use the
cyclic match that maximises over every shift. Every gate is identical for both.

#### Sparse carrier: L3 alone after Attack 3

{markdown_table(sparse_rows, SPARSE_HEADERS)}

#### L3 capacity floor

{markdown_table(floor_rows, FLOOR_HEADERS)}

#### Rendered-PDF image carriers

{markdown_table(image_attack_rows, ["Attack", "Extraction", "L4 bits", "Verdict", "Confidence"])}

### 3.3 Retyping / OCR-Noise Attribution

{markdown_table(retyping_rows, RETYPING_HEADERS)}

### 3.4 Collusion Resistance

{markdown_table(collusion_rows, COLLUSION_HEADERS)}

### 3.5 False-Accusation Safety Invariant

{markdown_table(safety_rows, ["Metric", "Result"])}

## 4. Known Limitations

The text path cannot measure L4 because it has no pixel carrier. The image benchmark
reports the observed L4 attribution result for every listed transformation; it does not
claim resilience beyond the measured transformations. OCR results are skipped rather
than estimated when Tesseract is unavailable.

## 5. Conclusion

The tables above are the complete empirical claims in this report and are regenerated
from the current implementation on every harness run.

---
Generated at {timestamp}; RNG seed: {RNG_SEED}; git commit: {git_commit()}.
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Run reproducible Tattletale evaluation benchmarks.")
    parser.add_argument("--emit-markdown", type=Path, metavar="PATH", help="Write the generated report to PATH.")
    args = parser.parse_args()

    seed_random_sources()
    started = time.perf_counter()
    registry, fingerprinted_texts, site_key = setup_benchmark_registry()
    excerpt_rows = benchmark_excerpt_length(registry, fingerprinted_texts, site_key)
    text_attack_rows = benchmark_attack_resilience(registry, fingerprinted_texts, site_key)
    sparse_rows = benchmark_sparse_carrier(registry, fingerprinted_texts, site_key)
    floor_rows = benchmark_capacity_floor(site_key)
    image_attack_rows = benchmark_image_resilience(registry, site_key)
    retyping_rows = benchmark_retyping(registry, fingerprinted_texts, site_key)
    safety_rows = benchmark_false_accusation_rate(registry, site_key)
    collusion_rows = benchmark_collusion_all()

    if args.emit_markdown:
        args.emit_markdown.write_text(
            build_markdown_report(
                excerpt_rows,
                text_attack_rows,
                sparse_rows,
                floor_rows,
                image_attack_rows,
                retyping_rows,
                safety_rows,
                collusion_rows,
            ),
            encoding="utf-8",
        )
        print(f"\nWrote generated report to {args.emit_markdown}")

    print(f"\nAll benchmarks completed in {time.perf_counter() - started:.2f} seconds.")


if __name__ == "__main__":
    main()
