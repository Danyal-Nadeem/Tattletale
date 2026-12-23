// Tattletale web console

function syncFileClearButton(inputEl) {
  if (!inputEl || !inputEl.id) return;
  const hasFile = !!(inputEl.files && inputEl.files.length > 0);
  const clearBtn = document.getElementById(`${inputEl.id}Clear`);
  if (clearBtn) {
    clearBtn.hidden = !hasFile;
  }

  // Show the chosen file's name in the drop box
  const nameEl = document.getElementById(`${inputEl.id}Name`);
  if (nameEl) {
    nameEl.textContent = hasFile ? inputEl.files[0].name : "Choose a file or drag it here";
  }
  inputEl.closest(".dropzone")?.classList.toggle("has-file", hasFile);
}

function clearFileInput(inputId) {
  const inputEl = document.getElementById(inputId);
  if (!inputEl) return;
  inputEl.value = "";
  syncFileClearButton(inputEl);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatVerdictLabel(verdict) {
  switch ((verdict || "").toUpperCase()) {
    case "IDENTIFIED":
      return "Identified";
    case "COLLUSION_DETECTED":
      return "Collusion detected";
    case "NO MATCH":
      return "No match";
    case "INCONCLUSIVE":
    default:
      return "Inconclusive";
  }
}

function switchTab(tabName) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));

  const targetTab = document.getElementById(`tab-${tabName}`);
  if (targetTab) {
    targetTab.classList.add('active');
  }

  const buttons = document.querySelectorAll('.tab-btn');
  buttons.forEach(btn => {
    if (btn.getAttribute('onclick') && btn.getAttribute('onclick').includes(tabName)) {
      btn.classList.add('active');
    }
  });

  if (tabName === 'logs') {
    loadAuditLogs();
  }
  if (tabName === 'attack-lab') {
    refreshAttackLab();
  }
  if (tabName === 'investigate') {
    refreshInvestigateDocs();
  }
}

// Preset Sample Corpora
const PRESETS = {
  exam: {
    title: "CS3002 Information Security - Final Examination (Fall 2026)",
    content: `CS3002 Information Security - Final Examination
FAST - National University of Computer and Emerging Sciences
Time Allowed: 3 Hours | Total Marks: 100

INSTRUCTIONS:
1. This is a strictly confidential examination paper. Unauthorized reproduction, forwarding, or sharing is punishable under university disciplinary regulations.
2. Attempt all questions. Show complete mathematical steps for full credit.

QUESTION 1 (25 Marks): Cryptographic Constructions
Consider a Canary Trap watermarking system that uses keyed HMAC-SHA256 to generate unique fingerprints for confidential document recipients.
(a) Demonstrate why using a secret owner key is essential to prevent framing attacks among adversarial recipients.
(b) Explain how Reed-Solomon error correction enables the recovery of an intact codeword even when an invigilator leaks only an excerpt of the exam.
(c) Compare the resilience of zero-width character embedding versus semantic synonym substitution when the document is retyped manually.

QUESTION 2 (25 Marks): Steganography in Practice
Intelligence agencies frequently utilize multi-layer invisible watermarks to track insider threats.
(a) Describe how Discrete Cosine Transform (DCT) coefficients in rendered PDF pages survive lossy JPEG compression when images are captured by mobile phones.
(b) Discuss the mathematical criteria for calculating a confidence score and why an inconclusive verdict is vital to avoid false accusations.

QUESTION 3 (20 Marks): Adversarial Analysis
An insider obtains a confidential paper and attempts to remove every hidden marker before forwarding it.
(a) Examine the sanitization pipeline an adversary would construct, and indicate which layers terminate first under automated normalization.
(b) A careless leaker frequently pastes only a portion of the document into a messaging application. Demonstrate how cyclic alignment allows the investigator to obtain the fingerprint from an arbitrary offset.
(c) Two recipients compare their individual copies to locate the differences. Describe the collusion strategy they would select, and explain why a probabilistic fingerprinting code is required to identify both participants.

QUESTION 4 (15 Marks): Forensic Procedure
A leaked excerpt arrives from an anonymous source and the administration must complete an investigation within one week.
(a) Construct the chain of custody an analyst should maintain so that the recovered evidence remains admissible.
(b) The initial analysis indicates a difficult case: the margin between the first and second candidate is narrow. Explain the correct verdict and justify the decision.
(c) Discuss the ethical obligations of an organization that quietly fingerprints internal documents without notifying its employees.

QUESTION 5 (15 Marks): System Design
(a) Propose a method to maintain attribution accuracy when a document is translated into another language.
(b) Estimate the minimum excerpt length, in words, required before your system should attempt to name a suspect, and show the reasoning behind your estimate.

END OF PAPER - Please verify that you have attempted every question before submission.`,
    recipients: `INV_01, Prof. Ahmed Khan, ahmed.khan@nu.edu.pk\nINV_02, Dr. Sara Malik, sara.malik@nu.edu.pk\nINV_03, Engr. Bilal Tariq, bilal.tariq@nu.edu.pk\nINV_04, Dr. Usman Riaz, usman.riaz@nu.edu.pk`
  },
  memo: {
    title: "Executive Board Memo - Project Titan Acquisition & Financial Forecast",
    content: `CONFIDENTIAL EXECUTIVE MEMORANDUM
To: Board of Directors and Senior Leadership
Date: November 2026
Subject: Project Titan Acquisition Terms and Q4 Financial Outlook

1. Executive Summary
The proposed acquisition of Titan Technologies will begin this quarter. Our primary objective is to obtain critical intellectual property and expand our market presence. This transaction requires strict confidentiality across all participating entities.

2. Financial Terms and Valuation
The purchase price will terminate the previous holding structure. We have conducted extensive audits to confirm accurate valuation figures. Preliminary estimates indicate sufficient cash reserves to complete the transaction without external debt.

3. Key Risk Factors
Maintaining operational security during the transition is vital. Any leaked information or unauthorized disclosure will jeopardize negotiations and signal premature market shifts. Each board member is personally responsible for safeguarding this memorandum.`,
    recipients: `DIR_A, Chairman David Vance, dvance@corp.com\nDIR_B, CFO Elena Rostova, erostova@corp.com\nDIR_C, CTO Marcus Sterling, msterling@corp.com\nDIR_D, General Counsel Sarah Lin, slin@corp.com`
  }
};

function loadSampleDoc(type) {
  const p = PRESETS[type];
  if (p) {
    document.getElementById("docTitle").value = p.title;
    document.getElementById("docContent").value = p.content;
    document.getElementById("recipientsRaw").value = p.recipients;
  }
}

// 1. Handle Distribute Form
async function handleDistribute(e) {
  e.preventDefault();
  const btn = document.getElementById("btnDistribute");
  btn.disabled = true;
  btn.innerText = "Generating copies...";

  const form = document.getElementById("distributeForm");
  const formData = new FormData(form);

  try {
    const res = await fetch("/api/distribute", {
      method: "POST",
      body: formData
    });

    const data = await res.json();
    if (!res.ok) {
      alert("Error: " + (data.detail || "Distribution pipeline failed."));
      return;
    }

    document.getElementById("distributionPlaceholder").style.display = "none";
    document.getElementById("distributionResults").style.display = "block";
    document.getElementById("outDocId").innerText = data.doc_id;
    document.getElementById("outRecipCount").innerText = data.recipients_count;

    const zipBtn = document.getElementById("btnDownloadZip");
    zipBtn.href = data.zip_url;
    zipBtn.style.display = "inline-flex";

    const tbody = document.getElementById("recipientsTableBody");
    tbody.innerHTML = "";

    data.recipients.forEach(r => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>
          <strong>${escapeHtml(r.name)}</strong> <span class="cell-id">[${escapeHtml(r.recipient_id)}]</span>
          <span class="cell-sub">${escapeHtml(r.email)}</span>
        </td>
        <td class="cell-mono codeword">0x${escapeHtml(r.codeword_hex.slice(0, 12))}...</td>
        <td class="col-right">
          <div class="cell-actions">
            <a href="${escapeHtml(r.txt_url)}" class="btn btn-secondary btn-sm" target="_blank">TXT</a>
            <a href="${escapeHtml(r.pdf_url)}" class="btn btn-secondary btn-sm" target="_blank">PDF</a>
          </div>
        </td>
      `;
      tbody.appendChild(tr);
    });

    updateDocumentDropdowns(data.doc_id, data.title);

  } catch (err) {
    alert("Could not generate copies: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerText = "Generate copies";
  }
}

function updateDocumentDropdowns(docId, docTitle) {
  const selects = [document.getElementById("invDocSelect"), document.getElementById("attackDocSelect")];
  selects.forEach(sel => {
    if (sel) {
      const opt = document.createElement("option");
      opt.value = docId;
      opt.innerText = `${docTitle} [${docId}]`;
      sel.appendChild(opt);
      sel.value = docId;
    }
  });
  loadRecipientsForAttack();
}

// 2. Handle Investigate Form
async function handleInvestigate(e) {
  e.preventDefault();
  const btn = document.getElementById("btnInvestigate");
  btn.disabled = true;
  btn.innerText = "Running investigation...";

  const form = document.getElementById("investigateForm");
  const formData = new FormData(form);

  try {
    const res = await fetch("/api/investigate", {
      method: "POST",
      body: formData
    });

    const data = await res.json();
    if (!res.ok) {
      alert("Investigation error: " + (data.detail || "Analysis failed."));
      return;
    }

    renderInvestigationResults(data);

  } catch (err) {
    alert("Investigation failed: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerText = "Run investigation";
  }
}

function evidencePresentation(status, carrierPresent) {
  if (!carrierPresent) {
    return { text: "N/A", className: "evidence-status-na" };
  }

  switch ((status || "").toUpperCase()) {
    case "STRONG":
    case "MODERATE":
    case "ACTIVE":
      return { text: "Pass", className: "evidence-status-pass" };
    case "STRIPPED/ABSENT":
    case "STRIPPED":
      return { text: "Stripped", className: "evidence-status-fail" };
    case "WEAK_SIGNAL":
    case "NOISE":
    case "FAIL":
      return { text: "Weak", className: "evidence-status-na" };
    case "UNINFORMATIVE":
    case "ABSENT":
    default:
      return { text: "N/A", className: "evidence-status-na" };
  }
}

function renderLayerEvidenceTable(container, layerEvidences, hasImageCarrier) {
  container.innerHTML = "";
  if (!layerEvidences) return;

  const layerNames = {
    L1: "Zero-Width Unicode",
    L2: "Whitespace & Punctuation",
    L3: "Synonyms (DistilBERT)",
    L4: "PDF DCT Watermark"
  };

  const tileState = { Pass: "is-pass", Stripped: "is-fail", Weak: "is-weak" };

  let tilesHtml = "";
  for (const [layerKey, ev] of Object.entries(layerEvidences)) {
    const presentation = evidencePresentation(
      ev.status,
      layerKey !== "L4" || hasImageCarrier === true
    );
    tilesHtml += `
      <div class="layer-tile ${tileState[presentation.text] || "is-na"}">
        <div class="layer-tile-top">
          <span class="layer-chip">${escapeHtml(layerKey)}</span>
          <span class="${presentation.className}">${presentation.text}</span>
        </div>
        <div class="layer-tile-name">${escapeHtml(layerNames[layerKey] || layerKey)}</div>
      </div>
    `;
  }

  container.innerHTML = `<div class="layer-tiles">${tilesHtml}</div>`;
}

// How the text layers were matched: located in the owner's original (phase-locked) or blind.
function traceModeNote(data) {
  const align = data.text_alignment || {};
  switch (data.trace_mode) {
    case "phase_locked":
      return `Trace: Phase-locked to the original document (${align.exact ? "exact" : "best-effort"} alignment, ${align.matched_tokens}/${align.excerpt_tokens} words)`;
    case "mixed":
      return "Trace: Phase-locked for some layers, blind for the rest";
    case "blind":
      return `Trace: Blind cyclic match${align.reason ? ` (${align.reason})` : ""}`;
    default:
      return "";
  }
}

function renderInvestigationResults(data) {
  document.getElementById("investigatePlaceholder").style.display = "none";
  document.getElementById("investigateResults").style.display = "block";

  const vSub = document.getElementById("verdictSubtitle");
  const vTag = document.getElementById("verdictTag");
  const vReason = document.getElementById("verdictReason");
  const confBar = document.getElementById("confidenceBar");
  const confVal = document.getElementById("confidenceVal");
  const marginVal = document.getElementById("marginVal");

  const verdict = data.verdict || "INCONCLUSIVE";
  vTag.innerText = formatVerdictLabel(verdict);

  if (verdict === "IDENTIFIED") {
    vTag.className = "badge-verdict badge-identified";
    vSub.innerText = `Leaker: ${data.leaker_name} [${data.leaker_id}]`;
  } else if (verdict === "COLLUSION_DETECTED") {
    const suspects = data.suspect_names?.length ? data.suspect_names : (data.suspects || []);
    vTag.className = "badge-verdict badge-inconclusive";
    vSub.innerText = `Collusion: ${suspects.join(", ")}`;
  } else if (verdict === "NO MATCH") {
    vTag.className = "badge-verdict badge-nomatch";
    vSub.innerText = "No match found";
  } else {
    vTag.className = "badge-verdict badge-inconclusive";
    vSub.innerText = data.reason || "Attribution inconclusive";
  }

  const traceNote = traceModeNote(data);
  const diagnostic = verdict === "INCONCLUSIVE" || !data.reason ? "" : `Diagnostic: ${data.reason}`;
  vReason.innerText = [diagnostic, traceNote].filter(Boolean).join("\n");

  const attributionMade = verdict === "IDENTIFIED" || verdict === "COLLUSION_DETECTED";
  if (attributionMade && data.confidence_pct !== undefined) {
    confBar.style.width = `${data.confidence_pct}%`;
    confVal.innerText = `${data.confidence_pct}%`;
  } else {
    confBar.style.width = "0%";
    confVal.innerText = "N/A";
  }
  if (data.margin_pct !== undefined) {
    marginVal.innerText = `${data.margin_pct}%`;
  }

  renderLayerEvidenceTable(
    document.getElementById("layerGrid"),
    data.layer_evidences,
    data.has_image_carrier === true
  );

  // Candidate correlation table
  const tbody = document.getElementById("candidateTableBody");
  tbody.innerHTML = "";

  (data.candidate_rankings || []).forEach((c, idx) => {
    const tr = document.createElement("tr");
    const isTop = idx === 0 && data.verdict === "IDENTIFIED";
    const isSuspect = data.verdict === "COLLUSION_DETECTED" && (data.suspects || []).includes(c.recipient_id);
    const scoreWidth = Math.max(0, Math.min(100, Number(c.score_pct) || 0));
    tr.innerHTML = `
      <td class="cell-mono">#${idx + 1}</td>
      <td>
        <strong>${escapeHtml(c.name)}</strong> <span class="cell-id">[${escapeHtml(c.recipient_id)}]</span>
        ${isTop ? '<span class="badge-verdict badge-identified badge-inline">Primary</span>' : ''}
        ${isSuspect ? '<span class="badge-verdict badge-inconclusive badge-inline">Colluder</span>' : ''}
      </td>
      <td class="col-right">
        <span class="score-cell">
          <span class="score-track"><span class="score-fill ${isTop ? 'is-top' : ''}" style="display:block;width:${scoreWidth}%"></span></span>
          <span class="cell-mono score-num">${escapeHtml(c.score_pct)}%</span>
        </span>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

// 3. Attack Lab
async function refreshAttackLab() {
  const docSelect = document.getElementById("attackDocSelect");
  const recipSelect = document.getElementById("attackRecipientSelect");
  if (!docSelect || !recipSelect) return;

  try {
    const res = await fetch("/api/documents");
    const data = await res.json();
    if (!data.documents || data.documents.length === 0) {
      docSelect.innerHTML = '<option value="">No documents generated yet</option>';
      recipSelect.innerHTML = '<option value="">Generate copies on the Distribute tab first</option>';
      return;
    }

    const currentDocVal = docSelect.value;
    docSelect.innerHTML = "";
    data.documents.forEach((d) => {
      const opt = document.createElement("option");
      opt.value = d.doc_id;
      opt.innerText = `${d.title} [${d.doc_id}]`;
      docSelect.appendChild(opt);
    });

    if (currentDocVal && data.documents.some(d => d.doc_id === currentDocVal)) {
      docSelect.value = currentDocVal;
    } else {
      docSelect.value = data.documents[0].doc_id;
    }

    await loadRecipientsForAttack();
  } catch (err) {
    console.error("Error refreshing attack lab:", err);
  }
}

async function refreshInvestigateDocs() {
  const docSelect = document.getElementById("invDocSelect");
  if (!docSelect) return;
  try {
    const res = await fetch("/api/documents");
    const data = await res.json();
    if (data.documents && data.documents.length > 0) {
      const currentVal = docSelect.value;
      docSelect.innerHTML = '<option value="">Auto-scan all registered documents</option>';
      data.documents.forEach(d => {
        const opt = document.createElement("option");
        opt.value = d.doc_id;
        opt.innerText = `${d.title} [${d.doc_id}]`;
        docSelect.appendChild(opt);
      });
      if (currentVal && data.documents.some(d => d.doc_id === currentVal)) {
        docSelect.value = currentVal;
      }
    }
  } catch (err) {
    console.error("Error refreshing investigate docs:", err);
  }
}

async function loadRecipientsForAttack() {
  const docSelect = document.getElementById("attackDocSelect");
  const recipSelect = document.getElementById("attackRecipientSelect");
  if (!docSelect || !recipSelect) return;
  const docId = docSelect.value;

  recipSelect.innerHTML = '<option value="">Loading recipients...</option>';
  if (!docId) {
    recipSelect.innerHTML = '<option value="">Select document first</option>';
    return;
  }

  try {
    const res = await fetch("/api/documents");
    const data = await res.json();
    const targetDoc = data.documents.find(d => d.doc_id === docId);

    recipSelect.innerHTML = "";
    if (targetDoc && targetDoc.recipients && targetDoc.recipients.length > 0) {
      targetDoc.recipients.forEach(r => {
        const opt = document.createElement("option");
        opt.value = r.id;
        opt.innerText = `${r.name} [${r.id}]`;
        recipSelect.appendChild(opt);
      });
      recipSelect.selectedIndex = 0;
    } else {
      recipSelect.innerHTML = '<option value="">No recipients found</option>';
    }
  } catch (err) {
    recipSelect.innerHTML = '<option value="">Could not load recipients</option>';
  }
}

async function handleAttack(e) {
  e.preventDefault();
  const btn = document.getElementById("btnExecuteAttack");
  btn.disabled = true;
  btn.innerText = "Running attack...";

  const docSelect = document.getElementById("attackDocSelect");
  const recipSelect = document.getElementById("attackRecipientSelect");

  // Auto-select first doc if none selected but options exist
  if ((!docSelect.value || docSelect.value === "") && docSelect.options.length > 1) {
    docSelect.selectedIndex = 1;
    await loadRecipientsForAttack();
  }

  // Auto-select first recipient if available
  if ((!recipSelect.value || recipSelect.value === "") && recipSelect.options.length > 0) {
    recipSelect.selectedIndex = 0;
  }

  const docId = docSelect.value;
  const recipId = recipSelect.value;
  const attackRadio = document.querySelector('input[name="attackType"]:checked');

  if (!attackRadio) {
    alert("Select an attack vector.");
    btn.disabled = false;
    btn.innerText = "Run attack";
    return;
  }
  const attackType = attackRadio.value;

  if (!docId || !recipId) {
    alert("Generate copies on the Distribute tab first, or select a document and recipient.");
    btn.disabled = false;
    btn.innerText = "Run attack";
    return;
  }

  const formData = new FormData();
  formData.append("doc_id", docId);
  formData.append("recipient_id", recipId);
  formData.append("attack_type", attackType);

  try {
    const res = await fetch("/api/attack", {
      method: "POST",
      body: formData
    });

    const data = await res.json();
    if (!res.ok) {
      alert("Attack simulation error: " + (data.detail || "Failed"));
      return;
    }

    renderAttackResults(data);

  } catch (err) {
    alert("Attack failed: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerText = "Run attack";
  }
}

function renderAttackResults(data) {
  document.getElementById("attackPlaceholder").style.display = "none";
  document.getElementById("attackResults").style.display = "block";

  const vTag = document.getElementById("attackVerdictTag");
  const vSub = document.getElementById("attackVerdictSubtitle");
  const vDesc = document.getElementById("attackDescription");
  const confBar = document.getElementById("attackConfidenceBar");
  const confVal = document.getElementById("attackConfVal");
  const marginVal = document.getElementById("attackMarginVal");
  const preview = document.getElementById("attackPreviewText");

  const verdict = data.verdict || "INCONCLUSIVE";
  vTag.innerText = formatVerdictLabel(verdict);

  if (verdict === "IDENTIFIED") {
    vTag.className = "badge-verdict badge-identified";
    vSub.innerText = `Identified: ${data.leaker_name}`;
  } else if (verdict === "COLLUSION_DETECTED") {
    const suspects = data.suspect_names?.length ? data.suspect_names : (data.suspects || []);
    vTag.className = "badge-verdict badge-inconclusive";
    vSub.innerText = `Collusion: ${suspects.join(", ")}`;
  } else if (verdict === "NO MATCH") {
    vTag.className = "badge-verdict badge-nomatch";
    vSub.innerText = "No match found";
  } else {
    vTag.className = "badge-verdict badge-inconclusive";
    vSub.innerText = data.reason || "Attribution inconclusive";
  }

  vDesc.innerText = [
    data.attack_description ? `Profile: ${data.attack_description}` : "",
    traceModeNote(data),
  ].filter(Boolean).join("\n");

  const attributionMade = verdict === "IDENTIFIED" || verdict === "COLLUSION_DETECTED";
  if (attributionMade && data.confidence_pct !== undefined) {
    if (confBar) confBar.style.width = `${data.confidence_pct}%`;
    confVal.innerText = `${data.confidence_pct}%`;
  } else {
    if (confBar) confBar.style.width = "0%";
    confVal.innerText = "N/A";
  }
  if (data.margin_pct !== undefined) {
    marginVal.innerText = `${data.margin_pct}%`;
  }
  if (preview) {
    preview.innerText = data.attacked_preview || "No preview available";
  }

  renderLayerEvidenceTable(
    document.getElementById("attackLayerGrid"),
    data.layer_evidences,
    data.has_image_carrier === true
  );
}

// 4. Audit Logs
async function loadAuditLogs() {
  const tbody = document.getElementById("logsTableBody");
  tbody.innerHTML = '<tr><td colspan="7" class="table-status">Loading audit log...</td></tr>';

  try {
    const res = await fetch("/api/logs");
    const data = await res.json();

    if (!data.logs || data.logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="table-status">No entries in audit log</td></tr>';
      return;
    }

    tbody.innerHTML = "";
    data.logs.forEach(log => {
      const tr = document.createElement("tr");
      const verdict = log.verdict || "INCONCLUSIVE";
      let badgeClass = "badge-inconclusive";
      if (verdict === "IDENTIFIED") badgeClass = "badge-identified";
      else if (verdict === "NO MATCH") badgeClass = "badge-nomatch";

      tr.innerHTML = `
        <td class="cell-mono">#${log.id.toString().padStart(4, '0')}</td>
        <td class="cell-mono">${escapeHtml(log.doc_id || 'N/A')}</td>
        <td><span class="badge-verdict ${badgeClass}">${formatVerdictLabel(verdict)}</span></td>
        <td><strong>${escapeHtml(log.identified_leaker)}</strong></td>
        <td class="col-right cell-mono">${escapeHtml(log.confidence_pct)}%</td>
        <td class="col-right cell-mono">${Math.round(log.margin * 100)}%</td>
        <td class="cell-mono cell-muted">${escapeHtml(log.created_at)}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="table-status table-status-error">Error loading audit log: ${escapeHtml(err.message)}</td></tr>`;
  }
}

async function pasteFromClipboard() {
  try {
    const text = await navigator.clipboard.readText();
    document.getElementById("leakedText").value = text;
  } catch (err) {
    alert("Clipboard access blocked. Please paste manually using Ctrl+V.");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadSampleDoc("exam");
  loadRecipientsForAttack();

  // Sync attack row selection state
  const syncSelectedAttackRow = () => {
    document.querySelectorAll('.attack-row').forEach(row => row.classList.remove('selected'));
    const checked = document.querySelector('.attack-row input[type="radio"]:checked');
    checked?.closest('.attack-row')?.classList.add('selected');
  };

  syncSelectedAttackRow();
  document.querySelectorAll('.attack-row input[type="radio"]').forEach(radio => {
    radio.addEventListener('change', syncSelectedAttackRow);
  });
});
