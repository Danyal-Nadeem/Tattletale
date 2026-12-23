# 🔬 Tattletale Technical Specification & Architecture Manual

## 1. System Overview

**Tattletale** is an automated canary trap and multi-layer document watermarking platform built for
**CS3002 Information Security (Fall 2026)** at **FAST-NUCES**.

It addresses the limitation of DRM and access control lists: once an authorized user opens a document,
the content can leave through copy-paste, excerpting, lossy image recompression, or a photograph of the
screen. Tattletale does not prevent that. It attributes it, or refuses to.

This document describes what the code does. Where a design goal was not reached, the measured limit is
stated rather than the intention.

---

## 2. Cryptographic Model

### 2.1 Codeword generation — Tardos code keyed by HMAC

Each recipient receives a 64-bit codeword (`CODEWORD_BITS`). Bit $i$ is drawn from a Tardos
probabilistic fingerprinting construction:

$$p_i \sim \text{arcsine}, \quad X_{j,i} = \mathbb{1}\left[v_{j,i} < p_i\right]$$

- The bias vector $p_i$ is derived deterministically from `HMAC-SHA256(owner_key, "bias:{doc_id}:{i}")`,
  clamped away from 0 and 1 by a cutoff documented in `src/core/tardos.py`.
- The per-recipient draw $v_{j,i}$ comes from `HMAC-SHA256(owner_key, "cw:{doc_id}:{recipient_id}:{i}")`.

**Unforgeability.** Without $K_{\text{owner}}$ neither the bias vector nor any recipient's codeword can
be computed, so a recipient cannot manufacture a copy that frames someone else. This is the same
guarantee the plain HMAC codeword gave (`src/core/hmac_util.py`, still used for identity derivation).

**Why Tardos rather than plain HMAC.** A plain pseudorandom codeword gives no principled way to accuse
two recipients who blended their copies. The Tardos structure supports an accusation statistic with a
false-accusation bound, which is what §4.4 uses.

### 2.2 Reed-Solomon framing

| Field | Size |
|---|---|
| Sync marker `0xA659` | 2 bytes |
| Codeword | 8 bytes |
| RS parity ($t = 4$) | 8 bytes |
| **Frame total** | **18 bytes / 144 bits** |

The frame is repeated cyclically across the carrier capacity.

**Which layers carry which payload.** L1, L2 and L4 embed the full 144-bit frame. **L3 embeds the bare
64-bit codeword.** The reason is capacity: a document with only 10 synonym sites embedding a frame from
bit 0 would carry nothing but the 16-bit sync preamble, identical for every recipient, so L3 would
contribute zero identity. This was a real defect, found by measurement, and is why the payload differs
per layer.

**Honest note on error correction.** Attribution is by similarity matching against the registry, not by
RS decoding. `decode_codeword_frame` is implemented and unit-tested, including its $t+1$ failure
boundary, but the verdict path never calls it: resilience in practice comes from repetition plus
alignment plus statistical gating.

---

## 3. Four-Layer Embedding Engine

### Layer 1 — Zero-Width Unicode (`src/layers/l1_zerowidth.py`)

2-bit symbol mapping attached to inter-word positions:

| Bits | Code point |
|---|---|
| `00` | `U+200B` zero-width space |
| `01` | `U+200C` zero-width non-joiner |
| `10` | `U+200D` zero-width joiner |
| `11` | `U+FEFF` zero-width no-break space |

Delimiter `U+2060`. Invisible to a reader; survives copy-paste and rich-text transport.

### Layer 2 — Whitespace modulation (`src/layers/l2_whitespace.py`)

Inter-word space (`U+0020` = 0) versus non-breaking space (`U+00A0` = 1). Survives tools that purge
zero-width code points.

*Scope note:* earlier drafts of this document also claimed sentence-spacing and typographic-quote
sub-channels. Those are **not implemented**; L2 is the single space/NBSP channel.

### Layer 3 — Keyed, model-scored synonym substitution (`src/layers/l3_synonyms.py`)

187 curated interchangeable pairs. A candidate occurrence becomes an embedding site only if **both**
gates pass, and both are computable from the carrier text alone so that embed and extract agree:

- **Gate A — keyed PRF.** `HMAC-SHA256(site_key, context_key) / 2^32 < L3_SITE_RATE` where the context
  key is built from the canonicalised neighbouring words, not the absolute index — absolute indices
  would break under cropping. `site_key = HMAC-SHA256(owner_key, "l3-sites:{doc_id}")`.
- **Gate B — masked-LM naturalness.** DistilBERT (`distilbert-base-uncased`) scores both variants in
  context; the site is used only if both are plausible and their log-probabilities are close. This keeps
  swaps invisible to a reader and is the project's ML component.

`L3_SITE_RATE = 0.9`. It is deliberately below 1.0: at 1.0 the keyed gate would admit every candidate
and extraction would no longer depend on `site_key`, losing the keying property.

**Why the gates matter for safety.** Before keying, `extract_l3` read *every* occurrence of either
member of a pair as a payload bit, including words the author wrote before any watermarking. An
unmarked document therefore emitted plausible bits. Keyed sites remove that phantom signal.

### Layer 4 — 2D Block-DCT spread spectrum (`src/layers/l4_dct_pdf.py`)

Differential modulation of mid-frequency coefficients in 8×8 blocks:

$$\text{bit } 1: DCT(3,4) - DCT(4,3) > \alpha \qquad \text{bit } 0: DCT(4,3) - DCT(3,4) > \alpha$$

Implementation details that matter:

- Pages are rendered at `L4_RENDER_DPI = 150` and the watermarked raster is placed on a page of the
  **original size**, so a later 150 DPI render reproduces the embedded block grid exactly. Getting this
  wrong — writing a 96 DPI page, which resampled by 1.5625× on re-render — destroyed every block
  boundary and made the layer non-functional end to end.
- The offset is applied to R, G and B and extraction reads luminance; the embedder re-measures and tops
  up to survive clipping at white.
- Extraction searches the 64 pixel phases of the block-grid origin, resamples a whole-page image onto
  the canonical raster, soft-votes across blocks, marks differentials below `0.1·α` as **erasures**, and
  returns nothing at all unless a lock statistic exceeds `L4_MIN_LOCK = 4.0` (null lock measured at most
  2.64 across unmarked pages, noise and crops).

---

## 4. Forensic Tracing & Attribution

### 4.1 Alignment first (non-blind detection)

The owner holds the original document, so Tattletale aligns to it before scoring.

- **Text** (`src/tracing/text_align.py`): normalise away zero-width characters, NBSP, case and
  whitespace; canonicalise synonym variants; locate the excerpt in the original, falling back to a
  best-scoring token alignment when there is no exact hit. Returns per-layer bit offsets and an
  alignment quality indicator.
- **Images** (`src/tracing/image_align.py`): SIFT/ORB features and a RANSAC homography unwarp the
  screenshot onto the original page before DCT extraction.

### 4.2 Phase-locked versus blind matching

$$S_{\text{blind}}(R_i) = \max_{0 \le k < |C|}\left(1 - \frac{d_H(\text{leak}, \text{shift}_k(C_i))}{n}\right)
\qquad
S_{\text{locked}}(R_i) = 1 - \frac{d_H(\text{leak}, \text{shift}_{k^\*}(C_i))}{n}$$

With a known offset $k^\*$ only one hypothesis is tested, so the binomial p-value carries no 64-shift
multiple-comparison penalty. Measured effect, L1 and L2 stripped, L3 only:

| Excerpt | Matching | Identified | Median corrected $p$ |
|---|---|---|---|
| 30 words | phase-locked | 5/5 | $1.5\times10^{-4}$ |
| 30 words | blind | 0/5 | $3.2\times10^{-2}$ |
| 45 words | phase-locked | 5/5 | $1.2\times10^{-6}$ |
| 45 words | blind | 3/5 | $2.5\times10^{-4}$ |

### 4.3 Evidence fusion

$$S_{\text{fused}} = \frac{\sum_j w_j' \cdot s_j'}{\sum_j w_j'}, \qquad
w_j' = w_j \cdot \min\left(1, \frac{\text{bits}_j}{64}\right), \qquad
s' = \max(0,\, 2s - 1)$$

Both corrections exist for a reason. Scaling by recovered bits stops a 10-bit fragment — which matches
*every* codeword at some shift — from outvoting a full recovery. Chance-correcting the similarity moves
the zero point from 50% (coin flips) to 0, without which all candidates cluster near 0.85 and the
separation margin cannot distinguish the leaker from a stranger.

### 4.4 Tardos accusation stage

Recovers a consensus codeword from the layer with the most bits (majority vote per column, erasure when
votes or agreement are insufficient), then:

1. Scores every recipient; **two or more above threshold** $Z$ ⇒ `COLLUSION_DETECTED`.
2. Otherwise a pair likelihood-ratio test, Markov-bounded and Bonferroni-corrected over all $\binom{N}{2}$
   pairs, may name exactly one coalition.
3. The stage may only **add** a collusion verdict. It can never turn an inconclusive result into a
   single-name accusation.

### 4.5 The "no false accusation" invariant

`IDENTIFIED` requires every gate in the table below; any failure yields `INCONCLUSIVE`.

| Gate | Constant | Default |
|---|---|---|
| Layer balance | `MIN_LAYER_BALANCE` | 0.15 |
| Corrected chance probability | `MAX_CHANCE_P_VALUE` | $10^{-3}$ |
| Fused confidence | `MIN_CONFIDENCE_THRESHOLD` | 0.68 |
| Separation margin | `MIN_MARGIN_THRESHOLD` | 0.12 |
| Sole-recipient floor | `SINGLE_RECIPIENT_THRESHOLD` | 0.80 |

Verdicts: `IDENTIFIED`, `COLLUSION_DETECTED`, `INCONCLUSIVE`.

---

## 5. Adversarial Attack Matrix

| Attack | Real-world scenario | Defeats | Still attributes via | Measured |
|---|---|---|---|---|
| Strip zero-width | Sanitiser / regex filter | L1 | L2, L3 | 100% |
| Normalize whitespace | Reformatter | L2 | L1, L3 | 100% |
| Strip both L1 & L2 | Plain-text cleaner | L1, L2 | L3 | 100% |
| 40% partial excerpt | Chat quote | — | Alignment + repetition | 100% |
| Retyping noise 2–10% | Manual retyping, OCR errors | — | L3 | 100% |
| Lossy JPEG Q25 | WhatsApp recompression | Text layers | L4 | IDENTIFIED |
| Rescale 50–200%, 20% crop, noise | Screenshot handling | Text layers | L4 | IDENTIFIED |
| Perspective skew | Photo of a screen | Text layers, blind L4 | L4 with original as reference | IDENTIFIED aligned, inconclusive blind |
| 2-party collusion | Two recipients blend copies | Single-source markers | Tardos coalition test | 50–70% exact pair at 810 words, 0 innocents |

---

## 6. Capacity Floors

Standalone L3 attribution cannot clear the chance gate below these site counts:

| Recipients | 2 | 3 | 4 | 5 | 10 | 20 | 100 |
|---|---|---|---|---|---|---|---|
| Minimum L3 sites | 11 | 12 | 12 | 13 | 14 | 15 | 17 |

Collusion detection needs the 144-bit frame to repeat, i.e. a carrier of roughly 500+ words. At 135
words every codeword column is observed at most once, so a splice leaves nothing to vote on and the
system reports inconclusive instead of guessing.

---

## 7. Directory Layout

```
Tattletale/
├── src/
│   ├── config.py             Thresholds, weights, codeword parameters
│   ├── core/                 HMAC, Tardos codes, Reed-Solomon, bit streams
│   ├── layers/               L1–L4 embedding and extraction
│   ├── tracing/              text_align, image_align, similarity, scoring, tardos_recover
│   ├── storage/              SQLite registry and audit log
│   ├── attacks/              Text, image and collusion simulators
│   └── web/                  FastAPI backend, Jinja2 templates, JS/CSS
├── eval/benchmark.py         Reproducible suite; generates EVALUATION.md
├── tests/                    68 unit and integration tests
├── specs/                    Implementation specs per subsystem
├── demo_assets/              Upload fixtures
└── screenshots/              Captured UI evidence
```

---

## 8. Security Posture of the Tool Itself

In scope and implemented:

- Recipient identifiers are validated against `^[A-Za-z0-9_-]{1,64}$` at the distribute, download and
  attack endpoints, and resolved paths are checked to stay inside the document directory. Before this,
  a recipient line beginning `../../../../tmp/evil` was an arbitrary file write.
- All SQL uses parameterised queries.

Explicitly out of scope for a course prototype, and therefore **not** claimed:

- Authentication and authorisation. Every `/api/*` route is open.
- Production key management: the owner key comes from the `TATTLETALE_OWNER_KEY` environment variable
  (falling back to a public development constant), can be overridden per request by a form field, and is
  stored in plaintext in SQLite.
- Tamper-evident audit logging and evidence retention (the audit table is a plain mutable table).
