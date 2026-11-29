# Spec 02 — L3: real masked-LM swap scoring + keyed, disambiguated swap sites

## Goal
Make Layer 3 what the docs already claim and fix a soundness bug.

Two problems today, one change:
1. **False bits.** `src/layers/l3_synonyms.py:101-118` `extract_l3` reads *every* occurrence of either
   member of a synonym pair as a payload bit — including words the author wrote before any watermarking.
   A document that was never fingerprinted emits plausible-looking bits, which attacks the project's
   "no false accusations" invariant.
2. **The ML claim is fiction.** `torch` and `transformers` are in `requirements.txt`, the UI says
   "Synonyms (DistilBERT)" (`src/web/static/js/app.js:243,511`, `src/web/templates/index.html:232`), and
   `src/layers/l3_synonyms.py` contains no model at all — it is a 36-pair hardcoded regex substitution.

## Decisions (do exactly this)

### D1. Public API (hard contract — other agents are coding against it right now)
`src/layers/l3_synonyms.py` must export exactly:
```python
def derive_l3_site_key(owner_key: str, doc_id: str) -> bytes
def embed_l3(text: str, bitstring: str, site_key: bytes) -> str
def extract_l3(text: str, site_key: bytes) -> str
def count_l3_capacity(text: str, site_key: bytes) -> int
```
No default arguments, no backward-compatible shims, no `site_key=None` fallback. Another agent updates
the call sites in `src/web/app.py`; a third updates `eval/benchmark.py` and `tests/test_layers.py`.

`derive_l3_site_key` = `hmac.new(owner_key.encode(), f"l3-sites:{doc_id}".encode(), sha256).digest()`.

### D2. Keyed site selection (fixes the false-bit bug)
A candidate occurrence becomes a real embedding site only if **both** gates pass. Both gates must be
computable from the carrier text alone, so embed and extract agree without the original document.

- **Gate A — keyed PRF over local context.** Build a context key from the normalized neighbourhood of
  the occurrence, *not* its absolute index (absolute indices break under cropping, which the system must
  survive). Example: `prev_word.lower() + "|" + pair_canonical_form + "|" + next_word.lower()`, with
  non-alphabetic characters stripped, empty string for a missing neighbour. Accept when
  `int.from_bytes(hmac_sha256(site_key, context_key)[:4]) / 2**32 < L3_SITE_RATE`.
- **Gate B — masked-LM naturalness.** Both variants must be plausible in context, so no reader can spot
  the mark and no site carries a swap that reads wrong. Compute each variant's score with DistilBERT
  (`distilbert-base-uncased`, `transformers` fill-mask / masked token logits): mask the word position,
  take log-softmax, read the logit of each variant's token. Accept the site only when both variants are
  above `L3_MLM_MIN_LOGPROB` and `abs(logp_a - logp_b) <= L3_MLM_MAX_DELTA`.
  Multi-token variants: score with the mean of their sub-token log-probabilities.

Occurrences that fail either gate are left untouched by `embed_l3` **and skipped by `extract_l3`**, so a
never-fingerprinted document yields (near) zero L3 bits instead of noise.

### D3. Model handling
- Lazy global singleton: load the tokenizer/model on first use, reuse across calls, `model.eval()`,
  `torch.no_grad()`, CPU. Never load at import time.
- Cache gate-B decisions in a module-level dict keyed by the context key, so distributing to N recipients
  does not re-run the model N times over the same document.
- If the model cannot be loaded (no network on first run, no cache), raise a clear exception naming the
  missing prerequisite. Do **not** silently fall back to the old unfiltered behaviour.

### D4. Constants
Put them at module level in `src/layers/l3_synonyms.py` — `src/config.py` is owned by another agent and
you must not edit it:
`L3_SITE_RATE = 0.7`, `L3_MLM_MIN_LOGPROB = -9.0`, `L3_MLM_MAX_DELTA = 4.0`, `L3_MODEL_NAME = "distilbert-base-uncased"`.
Tune `L3_SITE_RATE` / `L3_MLM_*` if the round-trip test shows too few sites on the sample corpus, and say
what you tuned and why.

### D5. Keep
The `SYNONYM_PAIRS` table, `match_case` casing behaviour, and the bit convention (`0` → `pair[0]`,
`1` → `pair[1]`), cyclic repetition of the bitstring across accepted sites.

## Ownership (files you may edit — nothing else)
`src/layers/l3_synonyms.py`, `src/layers/__init__.py`, `tests/test_l3_sites.py` (new).
Do **not** touch: `src/config.py`, `src/web/*`, `eval/*`, `src/tracing/*`, `src/core/*`,
`tests/test_layers.py`, `EVALUATION.md`, `requirements.txt`.

## Verification (must run, report output)
Interpreter: `.venv/bin/python` (a background `pip install` may still be finishing; if `transformers`
fails to import, wait and retry once before reporting a blocker).
`tests/test_l3_sites.py` must cover, with real assertions:
1. **Round trip.** Embed a known bitstring into a multi-paragraph sample text, extract with the same
   `site_key`, and assert the extracted bits match the embedded bits for the sites used.
2. **Key sensitivity.** Extracting with a *different* `site_key` recovers a materially different site set
   (assert the extracted bitstring differs).
3. **No phantom signal — the point of the whole change.** A natural English document that was never
   passed through `embed_l3` must yield far fewer bits than the number of raw synonym occurrences in it;
   assert `len(extract_l3(doc, key))` is at most 40% of the pre-change occurrence count (count raw
   occurrences inline in the test with the same regex the module uses).
4. **Naturalness gate is live.** Assert at least one candidate occurrence in the sample is rejected by
   gate B, proving the model actually influences the site set (not just the PRF).
Then run `.venv/bin/python -m pytest tests/test_l3_sites.py -q` and report the output verbatim.
Do not run the full suite: other agents are editing other test files concurrently.

## Acceptance
- L3 is genuinely model-scored and keyed; unmarked prose no longer produces payload bits.
- The exported signatures match D1 exactly, so the parallel agents' call sites compile.
