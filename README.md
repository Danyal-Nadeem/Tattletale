<div align="center">

# Tattletale

**Find out who leaked the document.**

Every recipient gets a copy that looks identical. Each copy carries an invisible, keyed fingerprint.
When one leaks, by copy-paste, a short excerpt or a screenshot, Tattletale traces it back to the person who leaked it.

<p>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/FastAPI-web_app-009688?logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/DistilBERT-masked_LM-FFD21E?logo=huggingface&logoColor=black" alt="DistilBERT">
  <img src="https://img.shields.io/badge/tests-68_passing-2ea44f" alt="68 tests passing">
  <img src="https://img.shields.io/badge/CS3002-Information_Security-555" alt="CS3002 Information Security">
</p>

<img src="docs/images/investigate.png" alt="Investigate tab: a leaked copy traced to Dr. Sara Malik with 100% confidence, with all three text layers passing" width="900">

</div>

---

## Contents

- [The problem](#the-problem)
- [How it works](#how-it-works)
- [Results](#results)
- [Getting started](#getting-started)
- [Deployment](#deployment)
- [Technical details](#technical-details)
- [Known limitations](#known-limitations)
- [Repository layout](#repository-layout)
- [Team](#team)

## The problem

A confidential document such as an exam paper, a board memo or a pre-release spec goes to several people.
Access control stops mattering as soon as someone opens the file: the text can be pasted into a chat app,
quoted in part or photographed off a screen. Everyone held the same file, so nothing points to the source.

Intelligence services solved this with the **canary trap**: give each suspect a slightly different copy.
Tattletale automates the idea with a cryptographic fingerprint spread across four independent layers. It
names the leaker when the evidence is strong, and refuses to name anyone when it is not.

## How it works

| 1. Distribute | 2. Investigate | 3. Attack Lab |
|:---:|:---:|:---:|
| <img src="docs/images/distribute.png" alt="Distribute tab" width="280"> | <img src="docs/images/investigate.png" alt="Investigate tab" width="280"> | <img src="docs/images/attack-lab.png" alt="Attack Lab tab" width="280"> |
| Generate one fingerprinted TXT and PDF per recipient. | Paste a leaked excerpt or upload a file or screenshot, and get a verdict. | Sanitize a copy the way a leaker would, and check that it still traces. |

```mermaid
flowchart LR
    A["Document +<br/>recipient list"] --> B["Codeword engine<br/>Tardos code from HMAC-SHA256<br/>+ Reed-Solomon framing"]
    B --> L1["L1<br/>Zero-width Unicode"]
    B --> L2["L2<br/>Space / NBSP"]
    B --> L3["L3<br/>DistilBERT-checked<br/>synonym swaps"]
    B --> L4["L4<br/>DCT watermark<br/>in PDF pages"]
    L1 & L2 & L3 & L4 --> C["One fingerprinted<br/>copy per recipient"]
```

Each layer is built to survive a different kind of leak:

| Layer | Technique | Survives | Defeated by |
|---|---|---|---|
| **L1** | Zero-width Unicode characters, 2 bits per symbol | Copy-paste, email, chat apps | Tools that strip zero-width characters; screenshots |
| **L2** | Normal space vs non-breaking space | Copy-paste, zero-width stripping | Whitespace normalisation; screenshots |
| **L3** | Keyed synonym swaps (187 pairs), each one checked for naturalness by DistilBERT | Stripping, normalisation, retyping, OCR of screenshots | Paraphrasing; documents with too few swap sites |
| **L4** | Spread-spectrum watermark in mid-frequency DCT coefficients of rendered pages | JPEG down to Q25, rescaling, cropping, noise, skew | Blind perspective skew; heavy cropping |

When a leak comes in, the surviving bits are matched against **every** registered recipient. A name is
returned only if every statistical gate passes; otherwise the verdict is `INCONCLUSIVE`.

## Results

Measured by the benchmark suite. The full tables are in [`EVALUATION.md`](EVALUATION.md), generated with
the RNG seed and git commit recorded.

| Scenario | Result |
|---|---|
| Excerpts of 30+ words | **100%** correct attribution |
| 15-word excerpts | 60% correct, the rest safely inconclusive |
| Strip zero-width / normalise whitespace / both / 40% crop | **100%** each |
| Screenshot through JPEG Q25, 50–200% rescale, 20% crop, noise, skew | Identified (aligned to the original) |
| Retyping with 2%, 5% or 10% character errors | **100%** each |
| Documents that were never fingerprinted | **0** false accusations |
| Two colluders blending their copies (810-word document) | Exact pair named in 50–70% of runs, **0** innocents accused |

## Getting started

Requires **Python 3.11+**.

<details open>
<summary><b>Windows (PowerShell)</b></summary>

```powershell
git clone https://github.com/Danyal-Nadeem/Tattletale.git
cd Tattletale
python -m venv .venv
.venv\Scripts\pip install --index-url https://download.pytorch.org/whl/cpu torch
.venv\Scripts\pip install -r requirements.txt

$env:PYTHONPATH = "."
.venv\Scripts\python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```
</details>

<details>
<summary><b>macOS / Linux</b></summary>

```bash
git clone https://github.com/Danyal-Nadeem/Tattletale.git
cd Tattletale
python3 -m venv .venv
.venv/bin/pip install --index-url https://download.pytorch.org/whl/cpu torch
.venv/bin/pip install -r requirements.txt

PYTHONPATH=. .venv/bin/python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8000
```
</details>

Open <http://127.0.0.1:8000>. Click **Exam preset**, then **Generate copies**, then paste any copy's text into
**Investigate**.

> [!NOTE]
> - **Install `torch` first, from the CPU index as shown.** The default PyPI build pulls about 3 GB of unused NVIDIA libraries.
> - The DistilBERT model (`distilbert-base-uncased`, ~260 MB) downloads the first time L3 runs and is cached after that.
> - **Tesseract is optional.** It is only needed for reading text out of screenshots (OCR). Without it, screenshots still trace through the L4 watermark.

### Tests and benchmarks

```bash
PYTHONPATH=. python -m pytest tests/ -q                               # 68 tests
PYTHONPATH=. python -m eval.benchmark                                 # print the benchmark tables
PYTHONPATH=. python -m eval.benchmark --emit-markdown EVALUATION.md   # regenerate the report
```

`EVALUATION.md` is generated by the last command. Don't edit it by hand.

## Deployment

> [!IMPORTANT]
> Set **`TATTLETALE_OWNER_KEY`** to a long random secret before deploying:
>
> ```bash
> python -c "import secrets; print(secrets.token_hex(32))"
> ```
>
> Without it the app falls back to a development key that is public in this repository. Anyone who reads
> it can compute every recipient's codeword and frame them.

> [!WARNING]
> **There is no login.** Every page and `/api/*` route is open, so anyone with the URL can see the
> registered documents, recipient names and emails, and the audit log, and can download every copy.
> A public deployment is fine for a demo with the sample presets. Don't upload real confidential documents
> unless the app sits behind access control, such as your host's password protection or a private network.

| | |
|---|---|
| **Start command** | `uvicorn src.web.app:app --host 0.0.0.0 --port $PORT`, run from the repository root with `PYTHONPATH=.` |
| **Memory** | About 1.4 GB once DistilBERT is loaded. Plan for at least 2 GB. |
| **Storage** | The SQLite registry and generated copies are written to `data/`. Put it on a persistent disk; otherwise every redeploy erases all documents and audit logs. |
| **Optional system package** | `tesseract-ocr` for the screenshot OCR path |

## Technical details

<details>
<summary><b>Why the codeword is a Tardos code</b></summary>

A plain HMAC codeword can't be forged, but it says nothing when two recipients **blend their copies** to
erase the marks. Tattletale derives each recipient's bits from an arcsine-biased Tardos construction whose
randomness comes from `HMAC-SHA256(owner_key, …)`. Nobody without the owner key can compute another
recipient's codeword, so framing is impossible, and the accusation statistic can name **both** colluders
instead of guessing one.

The 64-bit codeword is wrapped in a Reed-Solomon frame (sync marker + parity, 144 bits) for L1, L2 and L4.
L3 carries the bare codeword.
</details>

<details>
<summary><b>Tracing pipeline</b></summary>

1. **Alignment.** The owner holds the original, so Tattletale aligns to it before reading any bits.
   - Text: [`text_align.py`](src/tracing/text_align.py) finds the excerpt inside the original after
     normalising away zero-width characters, NBSP and case, and returns each layer's bit offset. Each
     recovered bit is then compared against a known codeword position instead of trying all 64 cyclic shifts,
     which is what makes short excerpts decisive.
   - Images: [`image_align.py`](src/tracing/image_align.py) uses SIFT/ORB features and a homography to unwarp
     a screenshot onto the original page before DCT extraction.
   - With no original available, both fall back to a blind cyclic match, and the UI says which mode was used.
2. **Per-layer extraction** into bit strings, with erasures where the signal is too weak to call.
3. **Evidence fusion.** Layer weights are scaled by `bits_recovered / 64`, so a layer that recovered a
   fragment can't outvote one that recovered a full codeword.
4. **Tardos accusation.** Every recipient is scored. Two or more above the threshold, or a significant pair
   likelihood ratio, gives `COLLUSION_DETECTED` with a suspect list.
</details>

<details>
<summary><b>The "no false accusation" gates</b></summary>

`IDENTIFIED` requires **all** of these. If any one fails, the verdict is `INCONCLUSIVE`.

| Gate | Constant | Meaning |
|---|---|---|
| Layer balance | `MIN_LAYER_BALANCE = 0.15` | A near all-zero or all-one stream is not a fingerprint. Plain text has no NBSP, so L2 would otherwise read as a run of zeros. |
| Chance probability | `MAX_CHANCE_P_VALUE = 1e-3` | Binomial p-value of the winning match, Bonferroni-corrected for every recipient and layer tested. |
| Confidence floor | `MIN_CONFIDENCE_THRESHOLD = 0.68` | Fused, chance-corrected similarity. |
| Separation margin | `MIN_MARGIN_THRESHOLD = 0.12` | The best match must beat the runner-up. |
| Sole recipient | `SINGLE_RECIPIENT_THRESHOLD = 0.80` | A stricter floor when there is no runner-up to compare against. |

Similarity is chance-corrected as $s' = \max(0,\, 2s - 1)$, because a random stream already matches any
codeword about 50% of the time.
</details>

<details>
<summary><b>Attack Lab vectors</b></summary>

| # | Attack | What it tests |
|---|---|---|
| 1 | Strip zero-width Unicode | L2, L3 and L4 survival |
| 2 | Normalise whitespace and punctuation | L1, L3 and L4 survival |
| 3 | Strip both L1 and L2 | L3 attribution on its own |
| 4 | 40% partial crop | Alignment and excerpt recovery |
| 5 | Lossy JPEG (Q=25%) | L4 DCT survival |
| 6 | Two-party collusion | Tardos coalition detection |
</details>

## Known limitations

These are measured, not hypothetical:

1. **Paraphrasing defeats every layer.** Rewording removes the text carriers entirely. Out of scope, as stated in the proposal.
2. **L3 needs enough swap sites.** On its own, L3 needs about 12 keyed sites for 4 recipients and 15 for 20. A short, synonym-poor document returns inconclusive.
3. **Three-party collusion.** With 64 bits, naming all three colluders is out of reach; the system reports a partial result or inconclusive, never a guess.
4. **Blind perspective skew.** A skewed photo can't be realigned without the original page. With the original, it traces at full confidence.
5. **No authentication.** All routes are open. See [Deployment](#deployment).
6. **Key management is basic.** There is one owner key, read from `TATTLETALE_OWNER_KEY`. Rotation and per-tenant keys are out of scope.

## Repository layout

```
src/
  config.py        thresholds, weights, paths, codeword parameters
  core/            HMAC, Tardos codes, Reed-Solomon codec, bit streams
  layers/          L1 zero-width, L2 whitespace, L3 synonyms, L4 DCT/PDF
  tracing/         text and image alignment, similarity, scoring, Tardos recovery
  attacks/         text, image and collusion attack simulators
  storage/         SQLite registry and audit log
  web/             FastAPI app, template, CSS and JS
eval/benchmark.py  reproducible benchmark suite, generates EVALUATION.md
tests/             68 unit and integration tests
specs/             implementation specs for the major subsystems
demo_assets/       sample .docx, .txt and .png files for the upload paths
docs/images/       README screenshots
screenshots/       per-feature evidence captured for the course presentation (earlier UI)
```

More detail: [`SPEC.md`](SPEC.md) (implementation) and [`Tattletale_Design_Brief.md`](Tattletale_Design_Brief.md) (original design).

## Team

**CS3002 Information Security**, Fall 2026, section BCS-7H
FAST National University of Computer and Emerging Sciences (NUCES), November 2026

| Name | Roll no. |
|---|---|
| Muhammad Hassan Abaid | 23L-0584 |
| Danyal Ahmed | 23L-0746 |
| Muneeb ur Rehman | 23L-0511 |
