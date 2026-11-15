// Tattletale — Forensic Console Engine Script

function switchTab(tabName) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));

  const targetTab = document.getElementById(`tab-${tabName}`);
  if (targetTab) {
    targetTab.classList.add('active');
  }

  const buttons = document.querySelectorAll('.tab-btn');
  buttons.forEach(btn => {
    if (btn.getAttribute('onclick').includes(tabName)) {
      btn.classList.add('active');
    }
  });

  if (tabName === 'logs') {
    loadAuditLogs();
  }
}

// Preset Sample Corpora
const PRESETS = {
  exam: {
    title: "CS3002 Information Security — Final Examination (Fall 2026)",
    content: `CS3002 Information Security — Final Examination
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
(b) Discuss the mathematical criteria for calculating a confidence score and why an inconclusive verdict is vital to avoid false accusations.`,
    recipients: `INV_01, Prof. Ahmed Khan, ahmed.khan@nu.edu.pk\nINV_02, Dr. Sara Malik, sara.malik@nu.edu.pk\nINV_03, Engr. Bilal Tariq, bilal.tariq@nu.edu.pk\nINV_04, Dr. Usman Riaz, usman.riaz@nu.edu.pk`
  },
  memo: {
    title: "Executive Board Memo — Project Titan Acquisition & Financial Forecast",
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
  btn.innerText = "EMBEDDING MULTI-LAYER CARRIERS...";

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
          <b>${r.name}</b> [${r.recipient_id}]<br>
          <span style="color:var(--text-muted); font-size:10px;">${r.email}</span>
        </td>
        <td><code>0x${r.codeword_hex.slice(0, 12)}...</code></td>
        <td>
          <a href="${r.txt_url}" class="btn btn-secondary btn-sm" target="_blank">TEXT</a>
          <a href="${r.pdf_url}" class="btn btn-primary btn-sm" target="_blank">PDF</a>
        </td>
      `;
      tbody.appendChild(tr);
    });

    updateDocumentDropdowns(data.doc_id, data.title);

  } catch (err) {
    alert("System error: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerText = "GENERATE FINGERPRINTED COPIES";
  }
}

function updateDocumentDropdowns(docId, docTitle) {
  const selects = [document.getElementById("invDocSelect"), document.getElementById("attackDocSelect")];
  selects.forEach(sel => {
    if (sel) {
      const opt = document.createElement("option");
      opt.value = docId;
      opt.innerText = `${docTitle} [${docId}]`;
      opt.selected = true;
      sel.appendChild(opt);
    }
  });
  loadRecipientsForAttack();
}

// 2. Handle Investigate Form
async function handleInvestigate(e) {
  e.preventDefault();
  const btn = document.getElementById("btnInvestigate");
  btn.disabled = true;
  btn.innerText = "EXTRACTING & CORRELATING CARRIER SIGNALS...";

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
    alert("Telemetry failure: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerText = "EXECUTE FORENSIC ATTRIBUTION";
  }
}

function renderInvestigationResults(data) {
  document.getElementById("investigatePlaceholder").style.display = "none";
  document.getElementById("investigateResults").style.display = "block";

  const vBox = document.getElementById("verdictBox");
  const vTitle = document.getElementById("verdictTitle");
  const vTag = document.getElementById("verdictTag");
  const vSub = document.getElementById("verdictSubtitle");
  const vReason = document.getElementById("verdictReason");
  const confBar = document.getElementById("confidenceBar");
  const confVal = document.getElementById("confidenceVal");
  const marginVal = document.getElementById("marginVal");

  if (data.verdict === "IDENTIFIED") {
    vBox.className = "forensic-verdict-box threat";
    vTitle.innerText = "SOURCE LEAKER IDENTIFIED";
    vTag.className = "tag tag-threat";
    vTag.innerText = "THREAT CONFIRMED";
    vSub.innerText = `SUBJECT: ${data.leaker_name} [${data.leaker_id}]`;
  } else {
    vBox.className = "forensic-verdict-box inconclusive";
    vTitle.innerText = "FORENSIC VERDICT: INCONCLUSIVE";
    vTag.className = "tag tag-caution";
    vTag.innerText = "AMBIGUOUS / INSUFFICIENT";
    vSub.innerText = "SUBJECT: UNCONFIRMED (SAFETY THRESHOLD APPLIED)";
  }

  vReason.innerText = `DIAGNOSTIC LOG: ${data.reason}`;
  confBar.style.width = `${data.confidence_pct}%`;
  confVal.innerText = `${data.confidence_pct}%`;
  marginVal.innerText = `${data.margin_pct}%`;

  // Layer matrix grid
  const layerGrid = document.getElementById("layerGrid");
  layerGrid.innerHTML = "";

  const layers = [
    { key: "L1", name: "ZERO-WIDTH" },
    { key: "L2", name: "WHITESPACE" },
    { key: "L3", name: "SYNONYMS" },
    { key: "L4", name: "PDF-DCT" }
  ];

  layers.forEach(l => {
    const ev = data.layer_evidences[l.key] || { status: "UNAVAILABLE", bits_count: 0 };
    let statusClass = "status-null";
    if (ev.status === "STRONG") statusClass = "status-active";
    else if (ev.status === "MODERATE") statusClass = "status-moderate";
    else if (ev.status.includes("STRIPPED")) statusClass = "status-stripped";

    const cell = document.createElement("div");
    cell.className = "layer-matrix-cell";
    cell.innerHTML = `
      <div class="layer-cell-header">
        <span>${l.key} // ${l.name}</span>
        <span>BITS: ${ev.bits_count || 0}</span>
      </div>
      <div class="layer-cell-status ${statusClass}">[ ${ev.status} ]</div>
    `;
    layerGrid.appendChild(cell);
  });

  // Candidate correlation table
  const tbody = document.getElementById("candidateTableBody");
  tbody.innerHTML = "";

  (data.candidate_rankings || []).forEach((c, idx) => {
    const tr = document.createElement("tr");
    const isTop = idx === 0 && data.verdict === "IDENTIFIED";
    tr.innerHTML = `
      <td>#${idx + 1}</td>
      <td>
        <b>${c.name}</b> [${c.recipient_id}]
        ${isTop ? '<span class="tag tag-threat" style="margin-left:0.5rem;">PRIMARY SUSPECT</span>' : ''}
      </td>
      <td><code>${c.score_pct}%</code></td>
    `;
    tbody.appendChild(tr);
  });
}

// 3. Attack Lab
async function loadRecipientsForAttack() {
  const docSelect = document.getElementById("attackDocSelect");
  const recipSelect = document.getElementById("attackRecipientSelect");
  const docId = docSelect.value;

  recipSelect.innerHTML = '<option value="">Loading manifest...</option>';
  if (!docId) {
    recipSelect.innerHTML = '<option value="">-- Select document first --</option>';
    return;
  }

  try {
    const res = await fetch("/api/documents");
    const data = await res.json();
    const targetDoc = data.documents.find(d => d.doc_id === docId);

    recipSelect.innerHTML = "";
    if (targetDoc && targetDoc.recipients.length > 0) {
      targetDoc.recipients.forEach(r => {
        const opt = document.createElement("option");
        opt.value = r.id;
        opt.innerText = `${r.name} [${r.id}]`;
        recipSelect.appendChild(opt);
      });
    } else {
      recipSelect.innerHTML = '<option value="">No recipients found</option>';
    }
  } catch (err) {
    recipSelect.innerHTML = '<option value="">Manifest error</option>';
  }
}

async function handleAttack(e) {
  e.preventDefault();
  const btn = document.getElementById("btnExecuteAttack");
  btn.disabled = true;
  btn.innerText = "EXECUTING ADVERSARIAL SANITIZATION...";

  const docId = document.getElementById("attackDocSelect").value;
  const recipId = document.getElementById("attackRecipientSelect").value;
  const attackType = document.querySelector('input[name="attackType"]:checked').value;

  if (!docId || !recipId) {
    alert("Select both a target document and recipient copy.");
    btn.disabled = false;
    btn.innerText = "RUN ATTACK & VERIFY SURVIVAL";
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
    alert("Simulation failure: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerText = "RUN ATTACK & VERIFY SURVIVAL";
  }
}

function renderAttackResults(data) {
  document.getElementById("attackPlaceholder").style.display = "none";
  document.getElementById("attackResults").style.display = "block";

  const vBox = document.getElementById("attackVerdictBox");
  const vTitle = document.getElementById("attackVerdictTitle");
  const vTag = document.getElementById("attackVerdictTag");
  const vSub = document.getElementById("attackVerdictSubtitle");
  const vDesc = document.getElementById("attackDescription");
  const confVal = document.getElementById("attackConfVal");
  const marginVal = document.getElementById("attackMarginVal");
  const preview = document.getElementById("attackPreviewText");

  if (data.verdict === "IDENTIFIED") {
    vBox.className = "forensic-verdict-box threat";
    vTitle.innerText = "ATTRIBUTION SURVIVED ADVERSARIAL ATTACK";
    vTag.className = "tag tag-threat";
    vTag.innerText = "RESILIENT";
    vSub.innerText = `IDENTIFIED SOURCE: ${data.leaker_name}`;
  } else {
    vBox.className = "forensic-verdict-box inconclusive";
    vTitle.innerText = "ATTACK SUPPRESSED PRIMARY CARRIER";
    vTag.className = "tag tag-caution";
    vTag.innerText = "INCONCLUSIVE";
    vSub.innerText = "ATTRIBUTION SUPPRESSED";
  }

  vDesc.innerText = `ATTACK PROFILE: ${data.attack_description}`;
  confVal.innerText = `${data.confidence_pct}%`;
  marginVal.innerText = `${data.margin_pct}%`;
  preview.innerText = data.attacked_preview;

  // Layer matrix grid
  const layerGrid = document.getElementById("attackLayerGrid");
  layerGrid.innerHTML = "";

  const layers = [
    { key: "L1", name: "ZERO-WIDTH" },
    { key: "L2", name: "WHITESPACE" },
    { key: "L3", name: "SYNONYMS" },
    { key: "L4", name: "PDF-DCT" }
  ];

  layers.forEach(l => {
    const ev = data.layer_evidences[l.key] || { status: "UNAVAILABLE", bits_count: 0 };
    let statusClass = "status-null";
    if (ev.status === "STRONG") statusClass = "status-active";
    else if (ev.status === "MODERATE") statusClass = "status-moderate";
    else if (ev.status.includes("STRIPPED")) statusClass = "status-stripped";

    const cell = document.createElement("div");
    cell.className = "layer-matrix-cell";
    cell.innerHTML = `
      <div class="layer-cell-header">
        <span>${l.key} // ${l.name}</span>
        <span>BITS: ${ev.bits_count || 0}</span>
      </div>
      <div class="layer-cell-status ${statusClass}">[ ${ev.status} ]</div>
    `;
    layerGrid.appendChild(cell);
  });
}

// 4. Audit Logs
async function loadAuditLogs() {
  const tbody = document.getElementById("logsTableBody");
  tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;">// Fetching telemetry logs...</td></tr>';

  try {
    const res = await fetch("/api/logs");
    const data = await res.json();

    if (!data.logs || data.logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color:var(--text-muted);">// No forensic incidents registered in ledger.</td></tr>';
      return;
    }

    tbody.innerHTML = "";
    data.logs.forEach(log => {
      const tr = document.createElement("tr");
      const isIdentified = log.verdict === "IDENTIFIED";
      tr.innerHTML = `
        <td><code>#${log.id.toString().padStart(4, '0')}</code></td>
        <td><code>${log.doc_id || 'N/A'}</code></td>
        <td><span class="tag ${isIdentified ? 'tag-threat' : 'tag-caution'}">${log.verdict}</span></td>
        <td><b>${log.identified_leaker}</b></td>
        <td><code>${log.confidence_pct}%</code></td>
        <td><code>${Math.round(log.margin * 100)}%</code></td>
        <td style="color:var(--text-muted); font-size:10px;">${log.created_at}</td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:#f87171;">Telemetry error: ${err.message}</td></tr>`;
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
});
