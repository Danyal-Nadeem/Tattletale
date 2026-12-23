# 🕵️ Tattletale
### *Tracing Leaked Documents Using Multi-Layer Invisible Fingerprints*

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/FastAPI-0.135-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Course-CS3002_InfoSec-blue?style=for-the-badge" alt="CS3002" />
  <img src="https://img.shields.io/badge/Defense_Layers-4_Independent-green?style=for-the-badge" alt="4 Defense Layers" />
  <img src="https://img.shields.io/badge/Tests-68_passing-brightgreen?style=for-the-badge" alt="68 tests" />
</p>

---

## 👥 Course & Team Information

- **Course:** CS3002 Information Security (Fall 2026) | Section **BCS-7H**
- **Institution:** FAST - National University of Computer and Emerging Sciences (NUCES)
- **Team Members:**
  - **Muhammad Hassan Abaid** (`23L-0584`)
  - **Danyal Ahmed** (`23L-0746`)
  - **Muneeb ur Rehman** (`23L-0511`)
- **Project Type:** Prototype Security Product (Group)
- **Submission Date:** November 2026

---

## 📖 Problem Statement

When a confidential document (an exam paper, a board memo, a pre-release spec) goes to several
authorized recipients, access control stops mattering the moment someone opens the file. From then on
the content can be copy-pasted into a chat app, quoted as a short excerpt, or photographed off a screen,
and every recipient held an identical file, so nothing identifies the source of the leak.

Intelligence services solved this with the **canary trap**: give each suspect a subtly different copy.
Tattletale automates that idea with a keyed cryptographic fingerprint and four independent embedding
layers, then attributes a leak back to one recipient — or formally refuses to name anyone.

---

## 🛡️ Architecture

```
                        ┌──────────────────────────────────────────────┐
                        │       Master Document + Recipient List       │
                        └──────────────────────┬───────────────────────┘
                                               ▼
                               [ Codeword Engine: src/core ]
                     Tardos probabilistic fingerprinting code (64 bits),
                     each bit derived from HMAC-SHA256(owner_key, doc_id, …)
                        + Reed-Solomon framing (sync + parity = 144 bits)
                                               │
          ┌────────────────┬───────────────────┼───────────────────┐
          ▼                ▼                   ▼                   ▼
     [ Layer 1 ]      [ Layer 2 ]         [ Layer 3 ]         [ Layer 4 ]
   Zero-Width       Whitespace          DistilBERT-scored    2D Block-DCT
    Unicode         (space / NBSP)      keyed synonym swaps  spread spectrum
          └────────────────┴───────────────────┴───────────────────┘
                                               ▼
                           Per-recipient fingerprinted TXT + PDF
```

### Layer breakdown

| Layer | Technique | Carries | Survives | Defeated by |
|---|---|---|---|---|
| **L1** | Zero-width Unicode, 2 bits per symbol (`U+200B/200C/200D/FEFF`) | RS frame | Copy-paste, email, chat | Sanitisers that strip zero-width code points; screenshots |
| **L2** | Space vs non-breaking space (`U+00A0`) modulation | RS frame | Copy-paste, zero-width stripping | Whitespace normalisation; screenshots |
| **L3** | Keyed synonym substitution, 187 curated pairs, each swap site gated by a **DistilBERT masked-LM** naturalness check | Bare 64-bit codeword | Zero-width stripping, whitespace normalisation, retyping, OCR | Paraphrasing; documents with too few swap sites |
| **L4** | Differential mid-frequency DCT coefficients of 8×8 blocks in rendered pages | RS frame | JPEG down to Q25, rescaling, cropping, noise, skew (with the original as reference) | Blind perspective skew; heavy cropping |

### Why the codeword is a Tardos code

A plain HMAC codeword is unforgeable but says nothing when two recipients **blend their copies** to erase
the marks. Tattletale derives each recipient's bits from an arcsine-biased Tardos construction whose
randomness comes from `HMAC-SHA256(owner_key, …)`. The result keeps unforgeability — nobody without the
owner key can compute another recipient's codeword, so framing is impossible — while allowing an
accusation statistic that can name **both** colluders rather than guessing one.

---

## 🔍 Forensic tracing

1. **Alignment (non-blind).** The owner holds the original, so Tattletale aligns to it before reading bits.
   - Text: `src/tracing/text_align.py` locates the excerpt inside the original after normalising away
     zero-width characters, NBSP and case, and returns the per-layer bit offset. Matching is then
     **phase-locked** — each recovered bit is compared against a known codeword index instead of
     maximising over all 64 cyclic shifts. That removes the shift penalty from the statistics and makes
     short excerpts decisive.
   - Images: `src/tracing/image_align.py` uses SIFT/ORB features and a homography to unwarp a screenshot
     onto the original page raster before DCT extraction.
   - When no original is available, both paths fall back to a blind cyclic match, and the UI says which
     mode produced the verdict.
2. **Per-layer extraction** into bit strings, with per-bit erasures where the signal is too weak to call.
3. **Evidence fusion.** Layer weights (`LAYER_WEIGHTS`) are scaled by `bits_recovered / 64`, so a layer
   that recovered a fragment cannot outvote a layer that recovered a full codeword.
4. **Tardos accusation stage.** Scores every recipient; two or more above threshold, or a significant
   pair likelihood ratio, yields `COLLUSION_DETECTED` with a suspect list.

### The "no false accusation" gates

A verdict of `IDENTIFIED` requires **all** of these, and any one of them failing yields `INCONCLUSIVE`:

| Gate | Constant | Meaning |
|---|---|---|
| Layer balance | `MIN_LAYER_BALANCE = 0.15` | A near all-zero or all-one stream is not a fingerprint. Plain text has no NBSP, so L2 reads as a run of zeros that would otherwise correlate with whichever codeword shares that bias. |
| Chance probability | `MAX_CHANCE_P_VALUE = 1e-3` | Binomial p-value of the winning match, Bonferroni-corrected for every recipient tested and every layer fused. |
| Confidence floor | `MIN_CONFIDENCE_THRESHOLD = 0.68` | Fused, chance-corrected similarity. |
| Separation margin | `MIN_MARGIN_THRESHOLD = 0.12` | Best must beat runner-up. |
| Sole recipient | `SINGLE_RECIPIENT_THRESHOLD = 0.80` | Stricter floor when there is no runner-up to compare against. |

Similarity is chance-corrected as $s' = \max(0,\, 2s - 1)$, because a random stream already matches any
codeword at about 50%.

---

## 🧪 Attack Lab

Six adversarial vectors, runnable live from the web UI against any distributed copy:

| # | Attack | Tests |
|---|---|---|
| 1 | Strip zero-width Unicode | L2/L3/L4 survival |
| 2 | Normalize whitespace & punctuation | L1/L3/L4 survival |
| 3 | Strip both L1 and L2 | L3 standalone attribution |
| 4 | 40% partial crop | Alignment and excerpt recovery |
| 5 | Lossy JPEG (Q=25%) | L4 DCT survival |
| 6 | Two-party collusion | Tardos coalition detection |

---

## 🚀 Quickstart

### 1. Install

Python 3.11+ required.

```bash
git clone https://github.com/Danyal-Nadeem/Tattletale.git
cd Tattletale

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

> **Note on PyTorch.** L3 runs DistilBERT on CPU. Installing `torch` from PyPI pulls the CUDA build and
> roughly 3 GB of unused NVIDIA libraries. Prefer the CPU wheel:
> ```bash
> .venv/bin/pip install --index-url https://download.pytorch.org/whl/cpu torch
> ```
> The model (`distilbert-base-uncased`, ~260 MB) downloads on first use and is cached afterwards.

> **Optional: Tesseract.** OCR of leaked screenshots needs the system `tesseract` binary
> (`sudo apt install tesseract-ocr`). Without it, image tracing still works through the L4 DCT
> watermark; only the OCR text-recovery path reports `SKIPPED`.

### 2. Run the web app

```bash
PYTHONPATH=. .venv/bin/python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. Tabs: **Distribute**, **Investigate**, **Attack Lab**, **Audit Logs**.

> **Deploying.** Set the `TATTLETALE_OWNER_KEY` environment variable to a long random secret, for example
> the output of `python -c "import secrets; print(secrets.token_hex(32))"`. Without it the app falls back
> to a development key that is public in this repository, and anyone who reads it can compute every
> recipient's codeword.

### 3. Tests and benchmarks

```bash
PYTHONPATH=. .venv/bin/python -m pytest tests/ -q          # 68 tests
PYTHONPATH=. .venv/bin/python -m eval.benchmark            # print all benchmark tables
PYTHONPATH=. .venv/bin/python -m eval.benchmark --emit-markdown EVALUATION.md
```

`EVALUATION.md` is **generated**, not hand-written: every table in it comes from the command above, which
stamps the run with a UTC timestamp, the RNG seed and the git commit. Do not edit it by hand.

---

## 📊 Measured results

From the generated report. Figures are reproducible with the seed recorded in `EVALUATION.md`.

| Scenario | Result |
|---|---|
| Excerpts of 30 words or more | 100% correct attribution |
| 15-word excerpts | 60% correct, remainder safely inconclusive |
| Strip zero-width / normalise whitespace / both / 40% crop | 100% each |
| L4 through JPEG Q25, rescale 50–200%, 20% crop, noise, skew | IDENTIFIED (reference-aligned) |
| Retyping noise at 2%, 5%, 10% character error | 100% each |
| Untracked documents | 0 false accusations |
| 2-party collusion, 810-word carrier | 50–70% name the exact pair, 0 innocents accused |

Screenshots of every feature, captured from a live run, are in [`screenshots/`](screenshots/).
Sample upload fixtures are in [`demo_assets/`](demo_assets/).

---

## ⚠️ Known limitations

These are measured, not hypothetical, and are reported rather than hidden:

1. **Paraphrasing defeats every layer.** Rewriting the document in different words removes the text
   carriers entirely. Documented as out of scope in the project proposal.
2. **L3 needs enough swap sites.** Standalone L3 attribution needs about 12 keyed sites at 4 recipients
   and 15 at 20 recipients. A short, synonym-poor document falls below that and returns inconclusive.
3. **Three-party collusion.** At 64 bits, naming all three colluders is information-theoretically out of
   reach; the system reports a partial result or inconclusive, never a guess.
4. **Blind perspective skew.** A skewed photo without the original page available cannot be realigned;
   with the original it traces at full confidence.
5. **Key handling is course-scope.** The owner key is a form field with a default in `src/config.py`.
   Production key management is explicitly a non-goal of this project.

---

## 📂 Repository layout

```
src/
  config.py          Thresholds, weights, paths, codeword parameters
  core/              HMAC, Tardos codes, Reed-Solomon codec, bit streams
  layers/            L1 zero-width, L2 whitespace, L3 synonyms, L4 DCT/PDF
  tracing/           text alignment, image alignment, similarity, scoring, Tardos recovery
  attacks/           text, image and collusion attack simulators
  storage/           SQLite registry and audit log
  web/               FastAPI app, templates, static assets
eval/benchmark.py    Reproducible benchmark suite; generates EVALUATION.md
tests/               68 unit and integration tests
specs/               Implementation specs for the major subsystems
demo_assets/         Sample .docx / .txt / .png fixtures for the upload paths
screenshots/         Captured UI evidence, one per feature
```
