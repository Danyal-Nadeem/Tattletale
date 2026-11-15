# 🔬 Tattletale Technical Specification & Architecture Manual

## 1. System Overview

**Tattletale** is an enterprise-grade automated canary trap and multi-layer digital document watermarking platform developed for **CS3002 Information Security (Fall 2026)** at **FAST-NUCES**.

The system addresses the fundamental limitation of DRM and Access Control Lists: once an authorized user opens or views a document, they can leak confidential information via **copy-paste**, **excerpting**, **lossy image compression (e.g. WhatsApp / Telegram)**, or **screen captures (camera/smartphone photos)**.

---

## 2. Core Cryptographic Model

### 2.1. Codeword Generation (Unforgeability)
To ensure no recipient can forge another recipient's watermark or frame an innocent party:
$$\text{Codeword} = \text{Truncate}_{64}(\text{HMAC-SHA256}(K_{\text{owner}}, \text{DocID} \parallel \text{RecipientID}))$$
- $K_{\text{owner}}$: Secret 256-bit symmetric key retained exclusively by the document distributor.
- Length: 64 bits (8 bytes), providing an entropy space of $2^{64} \approx 1.84 \times 10^{19}$, rendering brute-force collision attacks infeasible.

### 2.2. Error-Correction Framing (Reed-Solomon)
To withstand character deletions, noisy OCR, and partial excerpting:
- **Codeword Payload:** 8 bytes
- **Reed-Solomon Parity ($2t$):** 8 parity bytes ($t = 4$ correctable byte errors)
- **Sync Marker:** 16-bit preamble `0xA659` (`1010011001011001`)
- **Total Frame Length:** 18 bytes (144 bits)

The frame is circularly repeated across the carrier capacity of the document.

---

## 3. Four-Layer Steganography Engine

```
                             [ Raw Input Document ]
                                       │
                ┌──────────────────────┴──────────────────────┐
                ▼                                             ▼
       [ Text Carrier Pipeline ]                    [ Visual Carrier Pipeline ]
                │                                             │
      ┌─────────┴─────────┐                         ┌─────────┴─────────┐
      ▼                   ▼                         ▼                   ▼
 [ Layer 1 ]         [ Layer 2 ]               [ Layer 3 ]         [ Layer 4 ]
 Zero-Width         Whitespace &                 Synonym            2D Block
  Unicode           Punctuation                Replacement         DCT Spread-
(\u200B..\u200D)   (NBSP / Quotes)            (DistilBERT)          Spectrum
```

### Layer 1: Zero-Width Unicode (`src/layers/l1_zerowidth.py`)
- Employs 2-bit symbol mapping attached invisibly to whitespace:
  - `00` $\to$ `\u200B` (Zero-Width Space)
  - `01` $\to$ `\u200C` (Zero-Width Non-Joiner)
  - `10` $\to$ `\u200D` (Zero-Width Joiner)
  - `11` $\to$ `\uFEFF` (Zero-Width Non-Breaking Space)
  - Delimiter: `\u2060` (Word Joiner)
- **Resilience:** 100% transparent to human readers; survives standard copy-paste and rich-text transmission.

### Layer 2: Whitespace & Punctuation Modulation (`src/layers/l2_whitespace.py`)
- Acts as a high-density backup if zero-width characters are purged:
  - Inter-word space modulation: `\x20` (0) vs `\u00A0` Non-Breaking Space (1).
  - Sentence spacing and typographic quote selection (`"` vs `“ ”`).
- **Resilience:** Survives tools that strip zero-width code points.

### Layer 3: Semantic Synonym Substitution (`src/layers/l3_synonyms.py`)
- Employs context-aware vocabulary pairs (e.g. *begin/start*, *purchase/buy*, *utilize/use*, *essential/vital*).
- Preserves grammatical naturalness and stylistic coherence.
- **Resilience:** Survives zero-width stripping, whitespace normalization, manual keyboard retyping, and Tesseract OCR scans.

### Layer 4: 2D Block-DCT Spread-Spectrum Watermark (`src/layers/l4_dct_pdf.py`)
- Modulates the mid-frequency Discrete Cosine Transform coefficients of $8 \times 8$ pixel blocks in rendered document pages.
- Differential modulation:
  $$\text{Bit } 1: DCT(3, 4) - DCT(4, 3) > \alpha$$
  $$\text{Bit } 0: DCT(4, 3) - DCT(3, 4) > \alpha$$
- **Resilience:** Resistant to JPEG lossy compression (down to Quality 20%), scaling, and smartphone camera photos.

---

## 4. Forensic Tracing & Attribution Decision Logic

### 4.1. Cyclic Hamming Alignment
To account for arbitrary leak offsets (e.g., when an excerpt starts in the middle of a paragraph):
$$S_{\text{max}}(R_i) = \max_{0 \le k < |C|} \left( 1 - \frac{d_H(\text{leak}, \text{shift}_k(C_i))}{|\text{leak}|} \right)$$

### 4.2. Multi-Layer Evidence Fusion
Fused confidence combines active layers:
$$S_{\text{fused}} = \frac{\sum_{j \in \{L1, L2, L3, L4\}} w_j \cdot S_j}{\sum_{j \in \text{active}} w_j}$$

### 4.3. The "No False Accusations" Invariant
To prevent innocent parties from being wrongly blamed:
1. **Confidence Threshold:** If $S_{\text{fused}} < 0.68$, output **INCONCLUSIVE**.
2. **Separation Margin:** If $S_{\text{best}} - S_{\text{runner\_up}} < 0.12$, output **INCONCLUSIVE** (ambiguous evidence).
3. **Signal Absence:** If all layers are stripped or uninformative, output **INCONCLUSIVE**.

---

## 5. Adversarial Attack Lab Matrix

| Attack Vector | Simulated Real-World Scenario | Defeats | Defended By |
|---|---|---|---|
| **Strip Zero-Width** | Sanitization tool / regex filter | L1 | L2, L3, L4 |
| **Normalize Whitespace** | Text reformatter / markdown formatter | L2 | L1, L3, L4 |
| **Strip Both L1 & L2** | Plain text cleaner | L1, L2 | L3 (Synonyms), L4 (PDF) |
| **Partial Excerpt (40%)** | Chat app quote / short snippet | Full-doc hashes | Reed-Solomon repetition |
| **Lossy JPEG (Q=25%)** | WhatsApp photo recompression | Direct visual LSB | L4 DCT spread-spectrum |
| **Collusion (2 Users)** | Malicious parties blending copies | Single-layer markers | Per-layer candidate analysis |

---

## 6. Directory Layout & Module Responsibilities

```
Tattletale/
├── src/
│   ├── config.py             # Global parameters & thresholds
│   ├── core/                 # HMAC, Reed-Solomon codec, bit streams
│   ├── layers/               # L1, L2, L3, L4 steganography modules
│   ├── tracing/              # Forensic attribution, similarity, OCR alignment
│   ├── storage/              # SQLite database & audit logs
│   ├── attacks/              # Adversary attack simulator
│   └── web/                  # FastAPI web backend, Jinja2, JS/CSS
├── eval/                     # Automated benchmark evaluation suite
├── tests/                    # 13 automated unit & integration tests
├── requirements.txt          # Python dependencies
├── README.md                 # Project documentation & team info
└── SPEC.md                   # Formal technical architecture specification
```
