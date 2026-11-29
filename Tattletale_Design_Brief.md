# Tattletale — Design Brief

**Multi-Layer Invisible Fingerprinting for Tracing Document Leaks**

| | |
|---|---|
| Course | CS3002 Information Security — Fall 2026 (BCS 7H/7K) |
| Project type | Prototype security product (individual) |
| Topic areas | Steganography · DRM · Forensic analysis · Digital signing |
| Proposal due | 25 Oct 2026 |
| Deliverables due | 29 Nov 2026 (in-class evaluation from 30 Nov) |

---

## 1. One-line pitch

Send the same confidential document to many people. Each copy looks identical but carries an invisible fingerprint. When a copy leaks, whether forwarded, copy-pasted or screenshotted, Tattletale identifies the person who leaked it.

## 2. Problem

Organisations constantly share sensitive documents with groups: exam papers with invigilators, board minutes with directors, pre-release product specs with partners, legal drafts with counsel. When one leaks, everyone had the same file, so there is no way to tell who leaked it. Access control stops at the moment the file is opened. After that, the content can travel freely and leaves no trail.

Intelligence agencies have long solved this with **canary traps**, where each suspect gets a subtly different version of a document. Tattletale automates the canary trap and makes it reliable. It is robust to the ways documents actually leak today: copy-paste into chat apps, partial quotes, and screenshots.

## 3. Goals

1. **Fingerprint:** produce N per-recipient copies of a document that are visually and semantically indistinguishable from the original.
2. **Trace:** given a leaked fragment (text, PDF or image), identify the recipient with a confidence score.
3. **Survive real leaks:** survive at least copy-paste, chat-app forwarding, partial excerpts, and screenshots.
4. **Unforgeable:** a recipient must not be able to make a copy that frames someone else.
5. **No false accusations:** when the evidence is weak, return "inconclusive" instead of a wrong name.

## 4. Non-goals (out of scope)

- Preventing leaks (Tattletale is detection and attribution, not DRM lock-down).
- Defending against a determined adversary who fully retypes *and* paraphrases the entire document.
- Video/audio fingerprinting.
- Production-grade key management or multi-tenant deployment.

## 5. Threat model

| Actor | Capability | Expected outcome |
|---|---|---|
| Careless leaker | Forwards the file / pastes full text | Traced with high confidence |
| Casual leaker | Pastes an excerpt into WhatsApp/Slack (may strip invisible chars) | Traced via surviving layers |
| Screenshot leaker | Screenshots a page, possibly cropped/compressed | Traced via image watermark + OCR of text layer |
| Aware leaker | Strips zero-width chars, normalises whitespace | Traced via synonym/linguistic layer |
| Retyper | Manually retypes the excerpt | Partially traced (linguistic layer survives exact retyping) |
| Paraphraser | Rewrites in own words | **Not traced**, a documented limitation |
| Colluding leakers (2+) | Diff their copies to find and remove marks | Analysed in the security evaluation; partial resistance |
| Framer | Tries to plant another recipient's fingerprint | Prevented by keyed (HMAC) codewords |

**Trust assumption:** the document owner (Tattletale operator) is trusted and keeps the secret key, the recipient registry, and the original document.

## 6. How it works

### 6.1 Fingerprint codeword (crypto core)

Each recipient gets a secret binary codeword:

```
codeword(r) = Truncate_L( HMAC-SHA256( K_owner, doc_id || recipient_id ) )
```

- `K_owner` is a secret key held only by the owner. Without it, nobody can compute another recipient's codeword, so framing someone is not possible (Goal 4).
- `L` is around 64 bits, encoded with **Reed–Solomon** error correction and repeated across the document so that partial or damaged leaks still decode.
- **Detection by matching, not decoding:** the extracted (noisy, partial) bits are compared against *every* registered recipient's codeword. The best match by Hamming similarity wins. The confidence score is the gap between the best and second-best match, plus the probability that the match is chance (a binomial test). If it falls below the threshold, the result is "inconclusive."

### 6.2 Embedding layers

Several independent layers, each designed for a different kind of leak:

| # | Layer | Technique | Survives | Fails against |
|---|---|---|---|---|
| L1 | **Zero-width** | Encode bits with U+200B / U+200C / U+200D / U+2060 between words | Copy-paste, email, most editors | Apps that strip them; screenshots |
| L2 | **Whitespace & punctuation** | Regular vs non-breaking space (U+00A0), single/double space after full stop, Oxford comma, straight vs curly quotes | Copy-paste, some normalisation | Aggressive normalisation; screenshots (partly) |
| L3 | **Linguistic (synonyms)** | At selected positions choose word A or B ("begin"/"start", "however"/"but", "can't"/"cannot") to encode bits | Copy-paste, stripping, **retyping, screenshots (via OCR)** | Paraphrasing |
| L4 | **Image watermark** | Spread-spectrum watermark in mid-frequency DCT coefficients of each rendered page; per-recipient pseudo-random pattern seeded by the codeword | Screenshots, JPEG compression, rescaling, moderate cropping | Heavy cropping, photos of screens at steep angles (stretch) |

**ML component:** L3 uses a masked language model (e.g. DistilBERT) to score candidate swaps in context. Only swaps where both alternatives are natural are used, which keeps the fingerprint undetectable to a human reader. This also covers the course's "use of ML encouraged" point.

### 6.3 Screenshot tracing pipeline

```
leaked image
  ├─► Align to original page (ORB features + homography, OpenCV)
  │     └─► Subtract original → correlate residual with each recipient's L4 pattern
  └─► OCR (Tesseract) → recover text → decode L3 (and L2 where visible)
          └─► Fuse evidence from all layers → ranked suspects + confidence
```

Because the owner has the original document, detection is **non-blind**: aligning to the original makes L4 far more robust than blind watermark extraction.

## 7. System architecture

```
┌──────────────────────── Tattletale ────────────────────────┐
│                                                             │
│  Web UI (FastAPI + HTML/JS, "Invisible Ink" theme, §14)      │
│   ├── "Distribute" tab: upload doc + recipient list          │
│   ├── "Investigate" tab: paste text / upload PDF / image     │
│   └── "Attack lab" tab: apply attacks, see what survives     │
│                                                             │
│  Core library (Python)                                       │
│   ├── crypto.py      HMAC codewords, Reed–Solomon            │
│   ├── text_layers.py L1 zero-width, L2 whitespace, L3 synonyms│
│   ├── image_layer.py L4 DCT spread-spectrum embed/detect     │
│   ├── render.py      fingerprinted text → per-recipient PDF  │
│   ├── trace.py       extraction, matching, evidence fusion   │
│   └── attacks.py     stripping, normalise, crop, JPEG, collude│
│                                                             │
│  Storage: SQLite (documents, recipients, layer positions)    │
│  Secrets: owner key in local keyfile (.env)                  │
└─────────────────────────────────────────────────────────────┘
```

**Input formats:** Markdown / plain text / .docx (text only).
**Output:** per-recipient PDF (fingerprinted text + watermarked page background) plus fingerprinted plain text.
**Tech stack:** Python 3.11, PyMuPDF, ReportLab, OpenCV, NumPy/SciPy, `reedsolo`, `pytesseract`, Hugging Face `transformers`, FastAPI + plain HTML/CSS/JS front-end (Streamlit can't do the UV-lens interaction cleanly), SQLite.

## 8. Demo script (in-class evaluation, ~5 min)

1. **Setup:** load a fake "Final Exam — CS3002" paper. Register three classmates as recipients. Click *Distribute* and get three PDFs.
2. **Show they're identical:** open two copies side by side. No visible difference.
3. **The leak:** a volunteer secretly picks a copy and either pastes a paragraph into WhatsApp or screenshots part of a page, then sends it to me.
4. **The reveal:** paste or upload it into *Investigate*. Tattletale names the leaker with a confidence score and a per-layer breakdown.
5. **Robustness:** in *Attack lab*, strip zero-width chars, JPEG-compress, crop. The leaker is still identified. Then show a paraphrase giving "inconclusive" (honest limitation).
6. **Anti-framing:** show that a recipient can't forge another person's fingerprint without the owner key.

## 9. Evaluation plan (security analysis section)

| Metric | How measured |
|---|---|
| Trace accuracy | % correct attribution across attacks × excerpt lengths, ~20 recipients |
| **False accusation rate** | % of cases where a *wrong* recipient is named above threshold (target ≈ 0%) |
| Minimum excerpt length | Shortest text fragment that still traces reliably, per layer |
| Imperceptibility | PSNR/SSIM for L4; small reader study ("spot the difference") for L3 |
| Robustness matrix | Each layer × each attack: survives / degraded / destroyed |
| Collusion resistance | Success rate when 2–3 copies are diffed and marks are averaged or removed |

Attacks tested: zero-width stripping, Unicode NFKC normalisation, whitespace collapse, chat-app forwarding (WhatsApp, Slack, Gmail), retyping, excerpting (10–100%), JPEG quality 90→30, rescale 50–200%, crop 10–60%, screenshot at different zoom levels, two- and three-party collusion.

## 10. Timeline (solo, ~5 weeks)

| Week | Dates | Milestone |
|---|---|---|
| 0 | 20–25 Oct | Proposal submitted; project added to class sheet |
| 1 | 26 Oct – 1 Nov | Crypto core (HMAC + Reed–Solomon), L1 & L2, text tracing end-to-end |
| 2 | 2 – 8 Nov | L3 synonym layer + DistilBERT swap scoring; evidence fusion and confidence |
| 3 | 9 – 15 Nov | L4 image watermark, PDF rendering, screenshot pipeline (align + OCR) |
| 4 | 16 – 22 Nov | Web UI in the "Invisible Ink" theme (3 tabs + UV lens + verdict stamp), attack suite, SQLite registry |
| 5 | 23 – 29 Nov | Run evaluation, write docs + security analysis, rehearse demo, submit |

**Minimum viable demo by end of Week 2:** text-only tracing (L1–L3) already makes a complete, impressive demo. L4 and screenshots add robustness on top.

## 11. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Screenshot watermark not robust enough | Non-blind detection with alignment to the original; fall back to OCR + L3 for screenshots |
| Synonym swaps read awkwardly | Language-model scoring plus a curated synonym list; reject low-confidence swaps |
| OCR errors corrupt L3 bits | Reed–Solomon + repetition; match against codewords instead of exact decoding |
| Short excerpts carry too few bits | Dense embedding (multiple layers per sentence); report minimum excerpt length honestly |
| Time overrun (solo) | Scope tiers: MVP = L1–L3 + CLI; target = + L4 + UI; stretch = collusion-resistant (Tardos) codes, photo-of-screen robustness |

## 12. Deliverables checklist (mapped to rubric)

- [ ] **Proposal (1 mark):** 1–2 pages: goals, scope, importance/applications
- [ ] **Source code (8 marks with evaluation):** GitHub repo, core library + UI + attack suite + tests
- [ ] **Run instructions:** `README.md` with setup (`pip install -r requirements.txt`, Tesseract install) and demo walkthrough
- [ ] **Architecture documentation:** diagrams and module descriptions (from Sections 6–7)
- [ ] **Security analysis (1 mark docs):** robustness matrix, accuracy/false-accusation results, collusion findings, limitations, lessons learned

## 13. Applications

Exam paper leak tracing · confidential corporate memos & board packs · pre-release product/press materials · legal discovery documents · journalist source protection auditing (and its ethics) · insider-threat investigations.

## 14. Visual identity — "Invisible Ink"

**Concept:** Tattletale should feel like a quiet forensic lab bound in paper: an elegant editorial document, not a hacker dashboard. Most security projects default to dark backgrounds with neon red and blue. Tattletale goes the other way, with warm paper, black ink, and a single violet "UV light" that reveals what is hidden. The product is about invisible marks on documents, so the interface itself looks like a document.

### Palette

| Token | Hex | Use |
|---|---|---|
| Paper | `#F7F4EE` | App background (warm off-white) |
| Sheet | `#FFFFFF` | Document cards, raised surfaces |
| Ink | `#1A1A1A` | Body text, primary buttons |
| Graphite | `#6B665C` | Secondary text, labels |
| Hairline | `#E3DCC9` | 1px borders and dividers (depth comes from hairlines, not shadows) |
| **UV Violet** | `#6E3CFF` | *Only* for revealed hidden marks, the UV lens glow, and fingerprint bits |
| **Stamp Red** | `#B3261E` | *Only* for the "IDENTIFIED" verdict stamp |
| Verified Green | `#3F6E52` | Layer survived / match OK |
| Dark mode | Ink `#121110` bg · Paper `#EDE8DF` text · violet glows brighter | Like a darkroom under blacklight |

Rule: violet and red are reserved for these meanings and never used as decoration, so they carry weight when they appear.

### Typography (all free)

- **Display:** *Instrument Serif* or *Newsreader* (Google Fonts) for headings, the wordmark and verdicts. Weight 400, never bold.
- **UI / body:** *Inter*, 15–16px.
- **Forensic data:** *IBM Plex Mono* for codewords, hashes, bit strings, confidence scores and margin notes.
- **Accent:** *Redaction* (redaction.us; free for personal use, check the licence) only for the logo's redaction bar or the "classified" demo document.

### Signature interactions (the wow moments)

1. **UV lens:** hover a circular "blacklight" lens over any fingerprinted document. Underneath it, the hidden marks glow violet: zero-width characters show as small dots, swapped synonyms are underlined, altered spaces become visible ticks, and the image watermark shows as a faint violet pattern. Outside the lens the page looks completely normal. This is the main demo moment.
2. **Verdict stamp:** the investigation result lands as an inked rubber stamp, `IDENTIFIED · Ali R. · 99.2%` in Stamp Red. Weak evidence gets a grey `INCONCLUSIVE` stamp instead.
3. **Redacted suspect list:** recipient names stay behind black redaction bars until tracing finishes, then the guilty one is revealed and the rest stay redacted.
4. **Evidence ledger:** a quiet table with one row per layer (L1–L4) showing bits recovered, match % as a thin bar, and survived/destroyed. The mono "margin notes" explain each row.

### Layout & components

- Editorial single column (max ~760px) for documents; a two-pane layout (document | evidence ledger) for investigations.
- 8px spacing grid, generous whitespace, 6px corner radius, 1px hairline borders, no gradients, no glassmorphism, no stock icons of padlocks or hooded hackers.
- Motion is short and quiet (150–300ms opacity and position). The stamp gets one small "thunk": a scale from 1.15 to 1 with a 2° rotation.

### Logo idea

The wordmark **Tattletale** in Instrument Serif, followed by a short black redaction bar: *Tattletale ▬*. It looks plain, but under the UV lens a tiny violet bit-string appears beneath the letters, so the logo itself is fingerprinted.

## 15. Ethical note

Covert fingerprinting can be misused for surveillance or to unfairly blame someone. Tattletale shows a confidence score with a per-layer evidence breakdown and refuses to name anyone below the threshold. The documentation will discuss disclosure (organisations should state that documents are fingerprinted, which also deters leaks) and the risk of false accusation.

---

## Appendix A: Design inspiration sources

**Design references (minimal, editorial, professional)**
- [Paper Website design system](https://www.webdesignhot.com/design.md/paper-website/): warm off-white canvas, serif type, hairline borders, rust accent used sparingly. This is the closest match to the base palette and layout.
- [Swiss style web design: everything you need to know (UX Planet)](https://uxplanet.org/swiss-style-web-design-everything-you-need-to-know-2b128fd327b9): grid discipline, restraint, typographic hierarchy.
- [Swiss style in web design (Tilda)](https://blog-en.tilda.cc/tpost/zsxaujziu1-swiss-style-in-web-design)
- [11 best minimal website UI design examples (DesignRush)](https://www.designrush.com/trends/minimal-website-ui-design)
- [The elegance of minimalism (UXPin)](https://www.uxpin.com/web-ui-design-trends-minimalism.html)
- [How Stripe designs beautiful websites (Lee Robinson)](https://archive.leerob.io/blog/how-stripe-designs-beautiful-websites): polish and detail in a professional product.

**Concept references (secrets, redaction, forensics)**
- [Redaction typeface (AIGA Eye on Design)](https://eyeondesign.aiga.org/a-typeface-inspired-by-legal-briefs-that-challenges-the-justice-system/): a font built from degraded legal documents. Source of the redaction-bar motif.
- [FontCode: hiding messages in font glyphs (Gigazine)](https://gigazine.net/gsc_news/en/20180511-fontcode): a related research idea about invisible marks in text.
- [12-step method to reveal secret writing (US National Archives, DocsTeach)](https://www.docsteach.org/documents/document/12step-method-to-reveal-secret-writing): historical invisible-ink revealing. Inspiration for the UV lens.
- [Detective evidence board UI kit (ArtStation)](https://nexavisuals.artstation.com/store/wekpB/detective-evidence-board-ui-kit) and [Detective Board](https://www.detectiveboard.it.com/): case-file metaphors (used lightly, without the cork-board kitsch).

**Real products**
- [Canarytokens (Thinkst) via Lenny Zeltser](https://zeltser.com/honeytokens-canarytokens-setup): the closest real product to Tattletale's idea, with a calm, no-nonsense UI.
- [Mullvad VPN apps (Behance case study)](https://www.behance.net/gallery/74594901/Mullvad-VPN-apps): a security product that stays plain and trustworthy.
- [Digimarc digital watermarking](https://www.digimarc.com/products): commercial invisible watermarking, a reference for how to explain hidden marks to non-experts.
- Linear, Stripe Press, Proton: restrained, high-craft professional interfaces.

**Anti-reference (what to avoid)**
- [Typical "cybersecurity dashboard" stock UI (Adobe Stock)](https://stock.adobe.com/images/cybersecurity-dashboard-ui-dark-theme-with-red-and-blue-highlights-real-time-threat-alerts-data-encryption-icons-secure-login-interface/977365158): dark, neon red and blue, padlock icons. This is what most class projects will look like.
