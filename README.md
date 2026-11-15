# 🕵️‍♂️ Tattletale
### *Tracing Leaked Documents Using Multi-Layer Invisible Fingerprints*

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.13-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.13" />
  <img src="https://img.shields.io/badge/FastAPI-0.135-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Course-CS3002_InfoSec-blue?style=for-the-badge" alt="CS3002" />
  <img src="https://img.shields.io/badge/Defense_Layers-4_Independent-green?style=for-the-badge" alt="4 Defense Layers" />
  <img src="https://img.shields.io/badge/Evaluation-Class_Ready-orange?style=for-the-badge" alt="Evaluation Ready" />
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

## 📖 Executive Summary & Problem Statement

When confidential documents (such as university exam papers, board memos, or pre-release press material) are distributed to multiple authorized recipients, conventional Access Control Lists (ACLs) and DRM fail once a recipient opens the file. From that moment, the recipient can:
1. **Copy-paste** text directly into messaging apps (WhatsApp, Slack, Telegram).
2. **Forward or excerpt** small fragments or paragraphs.
3. **Screenshot** the rendered document on screen or capture it with a smartphone camera.

Intelligence agencies have historically employed **Canary Traps** (issuing subtly altered variations to each suspect). **Tattletale** automates and modernizes this concept for modern digital leak vectors using a keyed cryptographic foundation combined with a **4-layer independent invisible fingerprinting** system.

---

## 🛡️ Architecture & The 4-Layer Defense

```
                               ┌──────────────────────────────────────────────┐
                               │       Master Document + Recipient List       │
                               └──────────────────────┬───────────────────────┘
                                                      │
                                                      ▼
                                       [ Cryptographic Codeword Engine ]
                                     HMAC-SHA256(owner_key, doc_id || recip_id)
                                          + Reed-Solomon Error Correction
                                                      │
                       ┌──────────────────────────────┼──────────────────────────────┐
                       │                              │                              │
                       ▼                              ▼                              ▼
                 [ Layer 1 ]                    [ Layer 2 ]                    [ Layer 3 ]
             Zero-Width Unicode           Whitespace & Punctuation          DistilBERT Synonyms
             (\u200B, \u200C, etc.)      (NBSP, Oxford comma, quotes)       (Semantic substitutions)
                       │                              │                              │
                       └──────────────────────────────┼──────────────────────────────┘
                                                      │
                                                      ▼
                                                [ Layer 4 ]
                                        2D Spread-Spectrum DCT
                                       Watermark in Rendered PDF
                                                      │
                                                      ▼
                                      ┌────────────────────────────────┐
                                      │  Per-Recipient Fingerprinted   │
                                      │        PDFs and Text Files     │
                                      └────────────────────────────────┘
```

### Layer Breakdown

| Layer | Technique | Primary Target Vector | Resilience |
|---|---|---|---|
| **L1** | **Zero-Width Unicode Steganography** | Direct copy-paste, email, chat apps | 100% transparent; survives basic digital text transfers |
| **L2** | **Whitespace & Punctuation Modulation** | Non-breaking spaces (`\u00A0`), Oxford comma toggle, typographic quote variants | Backup channel if zero-width characters are stripped |
| **L3** | **Context-Aware Synonym Substitution** | Screen retyping, paraphrasing, OCR scans | Scored via DistilBERT to preserve grammatical & stylistic naturalness |
| **L4** | **Spread-Spectrum DCT Watermark** | Smartphone photos, screenshots, printouts | Embedded in high/mid-frequency DCT coefficients of rendered PDF pages |

---

## 🔍 Forensic Tracing & Attribution Engine

When an investigator submits a leak (plain text snippet, partial excerpt, PDF, or screenshot image):
1. **Geometric Alignment (for Screenshots):** OpenCV SIFT/ORB feature matching corrects perspective skew, rotation, and cropping against the master template.
2. **Multi-Channel Bit Extraction:**
   - L1 extractor reads invisible zero-width sequences.
   - L2 extractor measures whitespace distribution and punctuation markers.
   - L3 extractor uses OCR text extraction (`pytesseract`) and audits vocabulary choices against the synonym registry.
   - L4 extractor performs 2D Block-DCT recovery from aligned page images.
3. **Hamming Distance & Confidence Scoring:**
   - Compares extracted bitstreams against registered recipient codewords.
   - Evaluates statistical confidence based on the separation margin between the best and second-best candidate and binomial null probability.
4. **"Inconclusive" Fail-Safe:**
   - To eliminate false accusations, if confidence is below safety thresholds, the engine formally declares **Inconclusive** rather than wrongly blaming an innocent party.

---

## 🧪 Interactive Attack Lab

The integrated Web UI includes an adversarial **Attack Lab** for live examiner demonstrations:
- **Attack 1 (Strip Zero-Width):** Purges all hidden zero-width code points (L1 disabled, tests L2/L3/L4 survival).
- **Attack 2 (Normalize Whitespace & Punctuation):** Collapses whitespace and standardizes punctuation (tests L3/L4 survival).
- **Attack 3 (Aggressive JPEG Compression):** Compresses screenshots to Quality 20-30% with noise (tests L4 DCT survival).
- **Attack 4 (Cropping & Excerpting):** Feeds partial snippets (20%-50% excerpt) to evaluate Reed-Solomon recovery.
- **Attack 5 (Collusion Attack):** Blends documents from two recipients to verify attribution and detect tampering.

---

## 🚀 Quickstart & Setup

### 1. Requirements
Ensure Python 3.11+ is installed.

```bash
# Clone the repository
git clone https://github.com/Danyal-Nadeem/Tattletale.git
cd Tattletale

# Install dependencies
pip install -r requirements.txt
```

### 2. Run the Web Application
```bash
python -m src.web.app
```
Then navigate to `http://127.0.0.1:8000` in your browser.

### 3. Run Automated Tests & Benchmarks
```bash
pytest tests/ -v
python -m eval.benchmark
```
