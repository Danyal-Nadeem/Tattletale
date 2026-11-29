# Spec 03 — Reproducible evaluation harness (image/PDF path, retyping attack, collusion, regression test)

## Goal
Every number in `EVALUATION.md` must be produced by running one command. Today it is not.

Verified gaps:
- `eval/benchmark.py` hardcodes `"L4": ""` in every scenario (`benchmark.py:100,142,187`) — L4 is never
  evaluated. `embed_l4_pdf` has never been round-tripped (PDF → render → embed → reopen → extract) in any
  test; `tests/test_layers.py:39-49` only touches a synthetic 64×64 numpy array.
- `eval/benchmark.py` imports `collusion_attack` and never calls it; its docstring promises 4 measurements
  and `main()` runs 3.
- `EVALUATION.md` §3.2 row "Attack 5: Lossy JPEG (Quality 25%)" and all of §3.4 "Collusion Resistance"
  correspond to no runnable code path.
- `src/attacks/text_attacks.py:35-55` `inject_typos` (the retyping/OCR-noise simulator) is dead code: no
  benchmark, no test, despite SPEC §3 claiming L3 survives retyping and OCR.
- The safety-critical "no false accusation" invariant has no pytest coverage: `tests/test_tracing.py:35-47`
  only tests a 4-bit too-short input, not a full-length non-recipient document.

## Decisions (do exactly this)

### D1. `eval/benchmark.py` — add the missing benchmarks
Keep the existing three (`benchmark_excerpt_length`, `benchmark_attack_resilience`,
`benchmark_false_accusation_rate`) working. Add:

1. **Real L4 column.** Stop hardcoding `"L4": ""`. For the text-only scenarios L4 is genuinely absent —
   report it as `N/A (text carrier)` rather than an empty string, and make sure the fused score ignores it
   (it already does: absent layers do not contribute weight).
2. **`benchmark_image_resilience()`** — the real L4/screenshot path:
   - Build a fingerprinted PDF with `create_base_pdf` + `embed_l4_pdf` (`src/layers/l4_dct_pdf.py`).
   - Render page 1 to an image, then apply each attack from `src/attacks/image_attacks.py`:
     JPEG quality 90 / 50 / 25, rescale 50% and 200%, crop 20%, gaussian noise, perspective skew.
   - Extract L4 bits from the attacked image, score with `evaluate_attribution`, record verdict +
     confidence per attack. This is where EVALUATION.md §3.2's JPEG row actually comes from.
   - If OCR (`pytesseract`) or its system binary is unavailable, record `SKIPPED (tesseract missing)` for
     the OCR-dependent rows and keep the pure-DCT rows running. Never fabricate a number.
3. **`benchmark_retyping()`** — wire `inject_typos` in at error rates 2%, 5%, 10% and report attribution
   accuracy per rate. This is the evidence for the "survives retyping / OCR noise" claim.
4. **`benchmark_collusion()`** — 5 recipients; for `mode` in `("paragraphs", "sentences", "halves")` and
   for 2-colluder and 3-colluder blends (3-party = blend the 2-party output with a third copy), report:
   catch rate (both/all colluders in `suspects`), partial catch (at least one), **false accusation of an
   innocent** (any non-colluder in `suspects` — target 0), and the verdict distribution.
5. `main()` calls all of them.

### D2. Machine-generated report
- `main()` accepts `--emit-markdown PATH`. With it, write the full report to `EVALUATION.md`:
  keep sections 1, 2, 4 and 5 as prose (edit the prose so it matches what the code now measures — delete
  any claim the harness does not produce), and regenerate every results table in section 3 from the live
  run. Add a footer line with the UTC timestamp, the RNG seed, and the git commit if available.
- Seed every random source (`random.seed`, `numpy.random.seed`) from a module constant so reruns match.
- Then actually run it and commit the regenerated `EVALUATION.md` content.

### D3. Permanent regression test — `tests/test_no_false_accusation.py` (new)
The project's core safety promise needs real coverage:
1. A full-length English document that was never fingerprinted → verdict must be `INCONCLUSIVE`.
2. A document fingerprinted for a recipient who is **not** in the registry used at trace time →
   `INCONCLUSIVE` (nobody is named).
3. A fingerprinted document traced against a 5-recipient registry → the correct recipient and no other.
4. Boundary on the error-correction claim: corrupt `t+1 = 5` bytes of an RS frame and assert
   `decode_codeword_frame` reports failure instead of returning wrong data
   (`src/core/rs_codec.py:32-56`; `tests/test_crypto.py` only tests the 3-byte success case today).

### D4. Call-site contract (other agents are changing these APIs right now — code against them)
- `src/layers/l3_synonyms.py`:
  `derive_l3_site_key(owner_key: str, doc_id: str) -> bytes`,
  `embed_l3(text: str, bits: str, site_key: bytes) -> str`,
  `extract_l3(text: str, site_key: bytes) -> str`,
  `count_l3_capacity(text: str, site_key: bytes) -> int`. No default arguments.
  Update every L3 call site in `eval/benchmark.py` and `tests/test_layers.py` accordingly.
- `src/tracing/scoring.py`:
  `evaluate_attribution(layer_extractions, recipient_registry, weights=None, bias_vector=None)`.
  `AttributionResult` gains `suspects: List[str]` (always present) and `tardos_scores: List[Dict]`;
  `verdict` is one of `"IDENTIFIED"`, `"INCONCLUSIVE"`, `"COLLUSION_DETECTED"`.
- `src/core/tardos.py`: `generate_tardos_codeword(owner_key, doc_id, recipient_id) -> bytes`,
  `tardos_bias_vector(owner_key, doc_id, length) -> list[float]`.
  The collusion benchmark builds recipients with `generate_tardos_codeword` and passes
  `bias_vector=tardos_bias_vector(...)` to `evaluate_attribution`, then reads `result.suspects`.

These modules may land slightly after you start. Write against the contract; if an import still fails at
the end, say so explicitly rather than stubbing anything.

## Ownership (files you may edit — nothing else)
`eval/benchmark.py`, `eval/__init__.py`, `EVALUATION.md`, `tests/test_no_false_accusation.py` (new),
`tests/test_layers.py`, `tests/test_attacks.py`, `tests/test_crypto.py`, `tests/test_tracing.py`,
`src/attacks/text_attacks.py`, `src/attacks/image_attacks.py`, `src/attacks/__init__.py`.
Do **not** touch: `src/tracing/*`, `src/core/*`, `src/layers/*`, `src/web/*`, `src/config.py`,
`src/storage/*`, `src/attacks/collusion.py`, `tests/test_tardos.py`, `tests/test_l3_sites.py`.

## Verification (must run, report output)
Interpreter: `.venv/bin/python` (a background `pip install` may still be running; retry once on an
ImportError before reporting a blocker).
1. `.venv/bin/python -m eval.benchmark --emit-markdown EVALUATION.md` — paste the console summary.
2. `.venv/bin/python -m pytest tests/test_no_false_accusation.py tests/test_layers.py tests/test_attacks.py tests/test_crypto.py tests/test_tracing.py -q`.
3. State plainly which rows are measured, which are `SKIPPED` and why.

## Acceptance
- One command regenerates every table in `EVALUATION.md`; no table in that file lacks a code path.
- L4, retyping and collusion are measured, not asserted.
- The no-false-accusation invariant fails CI if it ever regresses.
