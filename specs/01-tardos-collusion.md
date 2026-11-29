# Spec 01 — Tardos collusion-resistant fingerprinting + colluder identification

## Goal
Replace "collusion resistance" narrative with real code. Two deliverables:
1. Per-recipient codewords are **Tardos probabilistic fingerprinting codes**, still derived
   deterministically from the owner key (unforgeability preserved).
2. The tracing engine runs a **Tardos accusation stage** that can name *all* colluders, not one.

## Background (current state, verified)
- `src/core/hmac_util.py:17-29` `generate_codeword(owner_key, doc_id, recipient_id)` = first 8 bytes of
  HMAC-SHA256. Used at `src/web/app.py:147`.
- `src/tracing/scoring.py:37` `evaluate_attribution()` fuses per-layer cyclic-Hamming similarity and
  returns a single `leaker_id` (`scoring.py:25`). Structurally cannot name 2 colluders.
- `src/attacks/collusion.py` only splices two fingerprinted texts (alternate paragraphs / sentences / halves).
- `src/web/app.py` collusion branch (~L462-470) feeds the blended text into the same single-leaker path.

## Decisions (do exactly this)

### D1. `src/core/tardos.py` (new)
```python
def tardos_bias_vector(owner_key: str, doc_id: str, length: int) -> list[float]
def generate_tardos_codeword(owner_key: str, doc_id: str, recipient_id: str) -> bytes
def tardos_accusation_scores(
    y: str,                      # recovered bitstring, '0'/'1'/'?' (?' = erasure), len == length
    registry: dict[str, dict],   # recipient_id -> {..., "codeword_bits": str, ...}
    bias: list[float],
) -> list[tuple[str, float]]     # sorted desc by score
def tardos_threshold(length: int, num_recipients: int, epsilon1: float) -> float
```
- Bias vector: for position `i`, draw `p_i` from the arcsine (Beta(1/2,1/2)) distribution using a
  deterministic PRF stream `HMAC-SHA256(owner_key, f"bias:{doc_id}:{i}")`. Map the 64-bit PRF output to
  `u in (0,1)` then `p_i = sin^2(t/2 + pi/4)` with `t = (2u - 1) * (pi/2 - 2*arcsin(sqrt(t0)))`-style
  standard arcsine inverse CDF: `p_i = sin^2( (pi/2) * u' )` clamped to `[t0, 1-t0]` with cutoff
  `t0 = 1 / (900 * max(num_recipients_guess,2))` — use the simple documented form
  `p_i = clamp(sin^2(pi * u / 2), t0, 1 - t0)` with `t0 = 0.01`. Document the cutoff in a docstring.
- Codeword bit `i` for a recipient: `1 if v_i < p_i else 0`, where `v_i in [0,1)` comes from the PRF
  stream `HMAC-SHA256(owner_key, f"cw:{doc_id}:{recipient_id}:{i}")`. So the codeword is unforgeable
  without the owner key, exactly like the HMAC codeword it replaces, and distributed per Tardos.
- Length: `CODEWORD_BITS` from `src/config.py` (stays 64 so RS framing and carrier capacity are unchanged).
  Output bytes, MSB-first, same convention as `generate_codeword`.
- Score: `S_j = sum_i U(X_ji, p_i)` over non-erased positions where `y_i == 1` contributes
  `+sqrt((1-p_i)/p_i)` if `X_ji == 1` else `-sqrt(p_i/(1-p_i))`, and `y_i == 0` contributes the mirrored
  terms (`+sqrt(p_i/(1-p_i))` if `X_ji == 0` else `-sqrt((1-p_i)/p_i)`). Erasures `'?'` contribute 0.
  Normalize by `sqrt(number_of_scored_positions)` so the threshold is length-independent.
- `tardos_threshold`: `Z = TARDOS_Z_FACTOR * sqrt(2 * ln(num_recipients / epsilon1))` with
  `epsilon1 = TARDOS_EPSILON1` from config. Keep it a single clearly-documented formula.

### D2. Recovering `y` from noisy layer extractions — `src/tracing/tardos_recover.py` (new)
```python
def recover_consensus_bits(extracted_bits: str, length: int) -> str
```
- The layers emit the frame repeated many times at an unknown cyclic offset. Find the offset that
  maximizes agreement: for each shift `k in range(length)`, fold the stream into `length` columns and
  compute mean column agreement; keep the best shift.
- Per column: majority vote. Emit `'?'` when the column has fewer than `TARDOS_MIN_VOTES` (config, 2)
  votes, or when the majority fraction is below `TARDOS_MIN_AGREEMENT` (config, 0.6).
- The extracted stream is the **RS frame** bits (sync + RS payload), not the bare codeword. Use
  `src/core/rs_codec.py` / `src/core/bit_stream.py` helpers to locate the payload region, or fold on the
  full frame length and slice the codeword region — whichever you implement, state it in the docstring
  and prove it with a unit test on a clean round trip.

### D3. `src/tracing/scoring.py`
- `AttributionResult` gains two always-present fields:
  - `suspects: List[str] = field(default_factory=list)` — `[]` when INCONCLUSIVE, exactly one id when
    IDENTIFIED, two or more when COLLUSION_DETECTED.
  - `tardos_scores: List[Dict[str, Any]] = field(default_factory=list)` — `{"id", "name", "score", "above_threshold"}`.
- `verdict` is now one of `"IDENTIFIED"`, `"INCONCLUSIVE"`, `"COLLUSION_DETECTED"`.
- Signature becomes
  `evaluate_attribution(layer_extractions, recipient_registry, weights=None, bias_vector=None)`.
  When `bias_vector` is None the Tardos stage does not run (callers that have no document context);
  `suspects` is then `[leaker_id]` or `[]`. When `bias_vector` is provided, run the Tardos stage:
  1. Pick the layer with the most extracted bits, recover `y` via `recover_consensus_bits`.
  2. Score every recipient, compute `Z`.
  3. If two or more recipients are above `Z` → verdict `COLLUSION_DETECTED`, `suspects` = all above `Z`
     sorted desc, `leaker_id`/`leaker_name` = top scorer, `reason` explains the collusion finding.
  4. If exactly one is above `Z` and the existing confidence/margin gates pass → IDENTIFIED as today.
  5. If exactly one is above `Z` but the existing gates fail → stay INCONCLUSIVE. Tardos must never
     *weaken* the no-false-accusation invariant; it may only split a verdict into a collusion verdict.
- Keep `MIN_CONFIDENCE_THRESHOLD` / `MIN_MARGIN_THRESHOLD` behaviour otherwise untouched.
- Fix the single-recipient hole at `scoring.py:155`: when the registry has exactly one recipient the
  margin gate is skipped today. Require `best_score >= SINGLE_RECIPIENT_THRESHOLD` (config, 0.80) in
  that case instead of silently accepting the 0.68 floor.

### D4. `src/config.py`
Add: `TARDOS_EPSILON1 = 1e-3`, `TARDOS_Z_FACTOR = 1.0`, `TARDOS_MIN_VOTES = 2`,
`TARDOS_MIN_AGREEMENT = 0.6`, `SINGLE_RECIPIENT_THRESHOLD = 0.80`. Keep existing constants.
You own `src/config.py`; no other agent edits it.

### D5. Distribution + storage + API wiring
- `src/web/app.py:147`: use `generate_tardos_codeword(owner_key, doc_id, r_id)` instead of
  `generate_codeword`. Keep RS framing, keep storing `codeword.hex()`.
- `src/storage/database.py`: `get_all_recipients_for_doc` keeps working unchanged (bits come from the
  stored hex). Nothing to migrate: old rows simply trace as before.
- `/api/investigate` and `/api/attack` in `src/web/app.py`: fetch the document's `owner_key` from the
  `documents` table, build `bias = tardos_bias_vector(owner_key, doc_id, CODEWORD_BITS)` and pass it as
  `bias_vector=` to `evaluate_attribution`. Return `suspects` and `tardos_scores` in the JSON response.
- `src/web/app.py` collusion branch: after blending, run the same investigate path (with bias) so the
  endpoint can report both colluders. Persist the verdict via `log_investigation` for the collusion case.
- `src/web/static/js/app.js`: render a `COLLUSION_DETECTED` verdict and the suspect list. Minimal,
  consistent with the existing badge/table code — no restyling, no new design work.

### D6. Contract you must honour for parallel agents (do not deviate)
- `src/layers/l3_synonyms.py` is being changed in parallel to:
  `derive_l3_site_key(owner_key: str, doc_id: str) -> bytes`,
  `embed_l3(text: str, bits: str, site_key: bytes) -> str`,
  `extract_l3(text: str, site_key: bytes) -> str` (no default arguments).
  **You own all call sites in `src/web/app.py`**: update them to this signature
  (`site_key = derive_l3_site_key(owner_key, doc_id)`; investigate/attack read `owner_key` from the DB).
  Do not edit `src/layers/l3_synonyms.py` itself.

## Ownership (files you may edit — nothing else)
`src/core/tardos.py` (new), `src/tracing/tardos_recover.py` (new), `src/tracing/scoring.py`,
`src/tracing/__init__.py`, `src/core/__init__.py`, `src/config.py`, `src/web/app.py`,
`src/web/static/js/app.js`, `tests/test_tardos.py` (new), `src/attacks/collusion.py`.
Do **not** touch: `src/layers/*`, `eval/*`, `EVALUATION.md`, `tests/` other than `tests/test_tardos.py`,
`src/tracing/similarity.py`, `src/storage/database.py` unless strictly required (say so if you must).

## Verification (must run, report output)
Interpreter: `.venv/bin/python` (a background install may still be finishing; if an import fails, wait
and retry once rather than switching interpreters).
1. `.venv/bin/python -m pytest tests/ -q` — existing tests must stay green.
2. `tests/test_tardos.py` must contain, at minimum:
   - codeword determinism + key sensitivity (different owner key → different codeword),
   - bias vector determinism and range `(0,1)`,
   - clean round trip: embed a Tardos codeword via L1 into a sample text, extract, `recover_consensus_bits`
     returns the exact codeword with no erasures,
   - **2-colluder catch**: 5 recipients, blend two copies with `collusion_attack`, assert the verdict is
     `COLLUSION_DETECTED` and both real colluders are in `suspects`,
   - **innocent-not-accused**: the same scenario asserts a named non-colluder is absent from `suspects`.
3. A throwaway script that runs the real `/api/distribute` → `/api/attack` (collusion) path in-process
   (FastAPI `TestClient`) and prints the verdict + suspects. Delete it after reporting the output.

## Acceptance
- Colluders are named as a set, with a documented accusation statistic and threshold.
- No existing test regresses; the no-false-accusation invariant is never loosened.
- `EVALUATION.md` is **not** yours to edit — another agent regenerates it.
