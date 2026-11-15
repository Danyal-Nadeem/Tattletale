"""
FastAPI Web Application for Tattletale.
Serves the user interface and REST endpoints for Distribute, Investigate, and Attack Lab.
"""

import io
import os
import zipfile
import uuid
from pathlib import Path
from typing import Optional, List

from fastapi import FastAPI, UploadFile, File, Form, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from PIL import Image
import numpy as np
import pymupdf

from src.config import (
    DEFAULT_OWNER_KEY,
    UPLOAD_DIR,
    GENERATED_DIR,
    BASE_DIR,
)
from src.core.hmac_util import generate_codeword
from src.core.rs_codec import encode_codeword_frame
from src.core.bit_stream import bytes_to_bits
from src.layers.l1_zerowidth import embed_l1, extract_l1
from src.layers.l2_whitespace import embed_l2, extract_l2
from src.layers.l3_synonyms import embed_l3, extract_l3
from src.layers.l4_dct_pdf import create_base_pdf, embed_l4_pdf, extract_l4_image
from src.tracing.scoring import evaluate_attribution
from src.tracing.image_align import extract_text_and_watermark_from_image
from src.storage.database import (
    init_db,
    save_document,
    get_document,
    list_documents,
    save_recipient_distribution,
    get_all_recipients_for_doc,
    get_recipient_distribution,
    log_investigation,
    get_investigation_logs,
)
from src.attacks.text_attacks import (
    strip_zero_width,
    normalize_whitespace,
    crop_excerpt,
    inject_typos,
)
from src.attacks.image_attacks import (
    jpeg_compression_attack,
    crop_and_scale_attack,
    simulate_perspective_skew,
)
from src.attacks.collusion import collusion_attack

# Initialize Database
init_db()

app = FastAPI(
    title="Tattletale: Multi-Layer Document Fingerprinting",
    description="CS3002 Information Security Project - Tracing Leaked Documents",
    version="1.0.0"
)

# Static and Templates
app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Render main SPA dashboard."""
    docs = list_documents()
    return templates.TemplateResponse("index.html", {"request": request, "documents": docs})


# --- Distribution API ---

@app.post("/api/distribute")
async def distribute_document(
    title: str = Form(...),
    content: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    recipients_raw: str = Form(...),
    owner_key: str = Form(DEFAULT_OWNER_KEY)
):
    """
    Distributes a master document to multiple recipients.
    Generates per-recipient codewords, embeds L1, L2, L3 in text,
    and produces watermarked L4 PDFs.
    """
    # 1. Read document text
    doc_text = ""
    if file and file.filename:
        file_bytes = await file.read()
        filename = file.filename.lower()
        if filename.endswith(".pdf"):
            temp_pdf = pymupdf.open(stream=file_bytes, filetype="pdf")
            doc_text = "\n".join(page.get_text() for page in temp_pdf)
            temp_pdf.close()
        elif filename.endswith(".docx"):
            import docx
            doc_io = io.BytesIO(file_bytes)
            docx_file = docx.Document(doc_io)
            doc_text = "\n".join(p.text for p in docx_file.paragraphs)
        else:
            doc_text = file_bytes.decode("utf-8", errors="ignore")
    elif content:
        doc_text = content.strip()

    if not doc_text:
        raise HTTPException(status_code=400, detail="Document content cannot be empty.")

    doc_id = str(uuid.uuid4())[:8]
    save_document(doc_id, title, doc_text, owner_key)

    # 2. Parse recipients
    recipients = []
    for line in recipients_raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        r_id = parts[0]
        r_name = parts[1] if len(parts) > 1 else r_id
        r_email = parts[2] if len(parts) > 2 else f"{r_id.lower()}@university.edu"
        recipients.append({"id": r_id, "name": r_name, "email": r_email})

    if not recipients:
        raise HTTPException(status_code=400, detail="At least one recipient must be specified.")

    doc_dir = GENERATED_DIR / doc_id
    doc_dir.mkdir(parents=True, exist_ok=True)

    distribution_results = []

    for r in recipients:
        r_id = r["id"]
        r_name = r["name"]
        r_email = r["email"]

        # Generate HMAC codeword and RS encoded frame
        codeword = generate_codeword(owner_key, doc_id, r_id)
        rs_frame = encode_codeword_frame(codeword)
        frame_bits = bytes_to_bits(rs_frame)

        # Multi-layer embedding
        # L3: Synonyms substitution
        text_l3 = embed_l3(doc_text, frame_bits)
        # L2: Whitespace modulation
        text_l2 = embed_l2(text_l3, frame_bits)
        # L1: Zero-width characters
        fingerprinted_text = embed_l1(text_l2, frame_bits)

        # Save fingerprinted text file
        txt_filename = f"{r_id}_fingerprinted.txt"
        txt_path = doc_dir / txt_filename
        txt_path.write_text(fingerprinted_text, encoding="utf-8")

        # Generate base PDF with fingerprinted text and add L4 DCT watermark
        base_pdf_path = doc_dir / f"_{r_id}_base.pdf"
        wm_pdf_filename = f"{r_id}_fingerprinted.pdf"
        wm_pdf_path = doc_dir / wm_pdf_filename

        create_base_pdf(base_pdf_path, title, fingerprinted_text, r_name)
        embed_l4_pdf(base_pdf_path, wm_pdf_path, frame_bits)
        base_pdf_path.unlink(missing_ok=True)

        # Save to database
        save_recipient_distribution(
            doc_id=doc_id,
            recipient_id=r_id,
            name=r_name,
            email=r_email,
            codeword_hex=codeword.hex(),
            fingerprinted_text=fingerprinted_text,
            pdf_path=str(wm_pdf_path)
        )

        distribution_results.append({
            "recipient_id": r_id,
            "name": r_name,
            "email": r_email,
            "codeword_hex": codeword.hex(),
            "txt_url": f"/api/download/{doc_id}/{r_id}/txt",
            "pdf_url": f"/api/download/{doc_id}/{r_id}/pdf",
        })

    return {
        "status": "success",
        "doc_id": doc_id,
        "title": title,
        "recipients_count": len(recipients),
        "recipients": distribution_results,
        "zip_url": f"/api/download_zip/{doc_id}"
    }


# --- Download APIs ---

@app.get("/api/download/{doc_id}/{recipient_id}/{file_type}")
async def download_file(doc_id: str, recipient_id: str, file_type: str):
    """Download single fingerprinted file (txt or pdf)."""
    dist = get_recipient_distribution(doc_id, recipient_id)
    if not dist:
        raise HTTPException(status_code=404, detail="Distribution record not found.")

    doc_dir = GENERATED_DIR / doc_id
    if file_type == "pdf":
        file_path = doc_dir / f"{recipient_id}_fingerprinted.pdf"
        media_type = "application/pdf"
    else:
        file_path = doc_dir / f"{recipient_id}_fingerprinted.txt"
        media_type = "text/plain"

    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Requested file does not exist.")

    return FileResponse(str(file_path), media_type=media_type, filename=file_path.name)


@app.get("/api/download_zip/{doc_id}")
async def download_zip(doc_id: str):
    """Download all recipient files for a document in a single ZIP."""
    doc = get_document(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")

    doc_dir = GENERATED_DIR / doc_id
    zip_path = doc_dir / f"{doc_id}_all_recipients.zip"

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
        for file in doc_dir.iterdir():
            if file.name != zip_path.name and not file.name.startswith("_"):
                zipf.write(file, arcname=file.name)

    return FileResponse(str(zip_path), media_type="application/zip", filename=zip_path.name)


# --- Forensic Investigation API ---

@app.post("/api/investigate")
async def investigate_leak(
    doc_id: Optional[str] = Form(None),
    leaked_text: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None)
):
    """
    Forensically analyzes a leaked text fragment, PDF, or screenshot.
    Performs multi-layer bit extraction, compares against registered recipient codewords,
    and returns attribution verdict with confidence score and evidence table.
    """
    # Find matching document
    if not doc_id:
        docs = list_documents()
        if not docs:
            raise HTTPException(status_code=400, detail="No documents registered in the system.")
        doc_id = docs[0]["doc_id"]

    recipients_registry = get_all_recipients_for_doc(doc_id)
    if not recipients_registry:
        raise HTTPException(status_code=400, detail=f"No recipients registered for doc_id {doc_id}.")

    layer_extractions = {"L1": "", "L2": "", "L3": "", "L4": ""}
    leaked_preview = ""
    is_image = False
    ocr_text = ""
    alignment_info = None

    # Check file upload
    if file and file.filename:
        content_bytes = await file.read()
        filename = file.filename.lower()

        if filename.endswith((".png", ".jpg", ".jpeg", ".bmp", ".webp")):
            is_image = True
            pil_img = Image.open(io.BytesIO(content_bytes)).convert("RGB")
            img_np = np.array(pil_img)
            leaked_preview = f"[Image Leak: {file.filename}]"

            # Check if reference PDF exists to align against
            first_recip = next(iter(recipients_registry.values()))
            ref_pdf_path = first_recip.get("pdf_path", "")
            ref_template = None
            if ref_pdf_path and Path(ref_pdf_path).exists():
                ref_doc = pymupdf.open(ref_pdf_path)
                ref_pix = ref_doc[0].get_pixmap(dpi=150)
                ref_template = Image.frombytes("RGB", [ref_pix.width, ref_pix.height], ref_pix.samples)
                ref_doc.close()

            img_result = extract_text_and_watermark_from_image(img_np, ref_template)
            layer_extractions["L4"] = img_result["L4"]
            layer_extractions["L3"] = img_result["L3"]
            ocr_text = img_result["ocr_text"]
            alignment_info = {
                "aligned": img_result["is_aligned"],
                "message": img_result["alignment_msg"]
            }
            # Also try L1 and L2 on OCR text if any
            if ocr_text:
                layer_extractions["L1"] = extract_l1(ocr_text)
                layer_extractions["L2"] = extract_l2(ocr_text)

        elif filename.endswith(".pdf"):
            temp_pdf = pymupdf.open(stream=content_bytes, filetype="pdf")
            extracted_text = "\n".join(page.get_text() for page in temp_pdf)
            leaked_preview = extracted_text[:150]
            layer_extractions["L1"] = extract_l1(extracted_text)
            layer_extractions["L2"] = extract_l2(extracted_text)
            layer_extractions["L3"] = extract_l3(extracted_text)

            # Extract L4 from first page pixmap
            pix = temp_pdf[0].get_pixmap(dpi=150)
            page_img = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
            layer_extractions["L4"] = extract_l4_image(page_img)
            temp_pdf.close()

        else:
            extracted_text = content_bytes.decode("utf-8", errors="ignore")
            leaked_preview = extracted_text[:150]
            layer_extractions["L1"] = extract_l1(extracted_text)
            layer_extractions["L2"] = extract_l2(extracted_text)
            layer_extractions["L3"] = extract_l3(extracted_text)

    elif leaked_text:
        text_clean = leaked_text.strip()
        leaked_preview = text_clean[:150]
        layer_extractions["L1"] = extract_l1(text_clean)
        layer_extractions["L2"] = extract_l2(text_clean)
        layer_extractions["L3"] = extract_l3(text_clean)

    else:
        raise HTTPException(status_code=400, detail="Provide either leaked_text or an uploaded file.")

    # Run multi-layer forensic attribution
    attribution = evaluate_attribution(layer_extractions, recipients_registry)

    # Save to audit trail
    log_id = log_investigation(
        doc_id=doc_id,
        leaked_preview=leaked_preview,
        verdict=attribution.verdict,
        identified_leaker=attribution.leaker_name,
        confidence_pct=attribution.confidence_pct,
        margin=attribution.margin,
        details={
            "leaker_id": attribution.leaker_id,
            "reason": attribution.reason,
            "layer_evidences": attribution.layer_evidences,
            "candidate_rankings": attribution.candidate_rankings,
            "is_image": is_image,
            "alignment_info": alignment_info,
            "ocr_text": ocr_text[:300] if ocr_text else ""
        }
    )

    return {
        "status": "success",
        "investigation_id": log_id,
        "doc_id": doc_id,
        "verdict": attribution.verdict,
        "leaker_id": attribution.leaker_id,
        "leaker_name": attribution.leaker_name,
        "leaker_email": attribution.leaker_email,
        "confidence_score": attribution.confidence_score,
        "confidence_pct": attribution.confidence_pct,
        "margin": attribution.margin,
        "margin_pct": round(attribution.margin * 100, 1),
        "runner_up_name": attribution.runner_up_name,
        "reason": attribution.reason,
        "layer_evidences": attribution.layer_evidences,
        "candidate_rankings": attribution.candidate_rankings,
        "is_image": is_image,
        "ocr_preview": ocr_text[:200] if ocr_text else "",
        "alignment_info": alignment_info,
    }


# --- Adversarial Attack Lab API ---

@app.post("/api/attack")
async def execute_attack(
    doc_id: str = Form(...),
    recipient_id: str = Form(...),
    attack_type: str = Form(...)
):
    """
    Executes an attack on a recipient's fingerprinted artifact
    and automatically feeds the result into the Forensic Investigation Engine
    to prove layer survival live.
    """
    dist = get_recipient_distribution(doc_id, recipient_id)
    if not dist:
        raise HTTPException(status_code=404, detail="Recipient distribution not found.")

    original_text = dist["fingerprinted_text"]
    pdf_path = Path(dist["pdf_path"])
    recipients_registry = get_all_recipients_for_doc(doc_id)

    attacked_content_preview = ""
    layer_extractions = {"L1": "", "L2": "", "L3": "", "L4": ""}
    attack_description = ""

    if attack_type == "strip_l1":
        attack_description = "Stripped all hidden Zero-Width Unicode characters (L1 disabled)."
        attacked_text = strip_zero_width(original_text)
        attacked_content_preview = attacked_text[:250]
        layer_extractions["L1"] = extract_l1(attacked_text)  # Should be empty
        layer_extractions["L2"] = extract_l2(attacked_text)  # Survives
        layer_extractions["L3"] = extract_l3(attacked_text)  # Survives

    elif attack_type == "normalize_l2":
        attack_description = "Normalized whitespaces and standardized quotes (L2 disabled)."
        attacked_text = normalize_whitespace(original_text)
        attacked_content_preview = attacked_text[:250]
        layer_extractions["L1"] = extract_l1(attacked_text)  # Survives
        layer_extractions["L2"] = extract_l2(attacked_text)  # Disabled
        layer_extractions["L3"] = extract_l3(attacked_text)  # Survives

    elif attack_type == "strip_both":
        attack_description = "Stripped both L1 Zero-Width AND L2 Whitespace (Testing L3 Synonym survival)."
        attacked_text = normalize_whitespace(strip_zero_width(original_text))
        attacked_content_preview = attacked_text[:250]
        layer_extractions["L1"] = extract_l1(attacked_text)  # Empty
        layer_extractions["L2"] = extract_l2(attacked_text)  # Empty
        layer_extractions["L3"] = extract_l3(attacked_text)  # Survives!

    elif attack_type == "crop_excerpt":
        attack_description = "Extracted a 40% partial paragraph excerpt from the middle of the document."
        attacked_text = crop_excerpt(original_text, start_ratio=0.25, length_ratio=0.4)
        attacked_content_preview = attacked_text[:250]
        layer_extractions["L1"] = extract_l1(attacked_text)
        layer_extractions["L2"] = extract_l2(attacked_text)
        layer_extractions["L3"] = extract_l3(attacked_text)

    elif attack_type == "jpeg_compression":
        attack_description = "Rendered PDF page, compressed as lossy JPEG (Quality 25%), downscaled and reloaded."
        if pdf_path.exists():
            doc = pymupdf.open(str(pdf_path))
            pix = doc[0].get_pixmap(dpi=150)
            img_arr = np.array(Image.frombytes("RGB", [pix.width, pix.height], pix.samples))
            doc.close()
            attacked_img = jpeg_compression_attack(img_arr, quality=25)
            attacked_content_preview = "[JPEG Compressed Image (Quality 25%)]"
            layer_extractions["L4"] = extract_l4_image(attacked_img)
            # Try OCR
            img_res = extract_text_and_watermark_from_image(attacked_img)
            layer_extractions["L3"] = img_res["L3"]
        else:
            raise HTTPException(status_code=400, detail="PDF artifact not found for image attack.")

    elif attack_type == "collusion":
        # Find another recipient for collusion
        other_id = next((k for k in recipients_registry if k != recipient_id), None)
        if not other_id:
            raise HTTPException(status_code=400, detail="Collusion requires at least two registered recipients.")
        other_dist = get_recipient_distribution(doc_id, other_id)
        other_text = other_dist["fingerprinted_text"]
        attack_description = f"Collusion attack: Blended document paragraphs between {dist['name']} and {other_dist['name']}."
        attacked_text = collusion_attack(original_text, other_text, mode="alternate_paragraphs")
        attacked_content_preview = attacked_text[:250]
        layer_extractions["L1"] = extract_l1(attacked_text)
        layer_extractions["L2"] = extract_l2(attacked_text)
        layer_extractions["L3"] = extract_l3(attacked_text)

    else:
        raise HTTPException(status_code=400, detail=f"Unknown attack type: {attack_type}")

    # Run forensic attribution on the attacked sample
    attribution = evaluate_attribution(layer_extractions, recipients_registry)

    return {
        "status": "success",
        "attack_type": attack_type,
        "attack_description": attack_description,
        "attacked_preview": attacked_content_preview,
        "verdict": attribution.verdict,
        "leaker_name": attribution.leaker_name,
        "confidence_pct": attribution.confidence_pct,
        "margin_pct": round(attribution.margin * 100, 1),
        "reason": attribution.reason,
        "layer_evidences": attribution.layer_evidences,
        "candidate_rankings": attribution.candidate_rankings,
    }


# --- Metadata & Document API ---

@app.get("/api/documents")
async def get_all_documents():
    """Returns list of documents and their recipient counts."""
    docs = list_documents()
    enhanced = []
    for d in docs:
        recips = get_all_recipients_for_doc(d["doc_id"])
        enhanced.append({
            **d,
            "recipients_count": len(recips),
            "recipients": [
                {"id": r["id"], "name": r["name"], "email": r["email"]}
                for r in recips.values()
            ]
        })
    return {"documents": enhanced}


@app.get("/api/logs")
async def get_logs():
    """Returns investigation audit logs."""
    logs = get_investigation_logs(50)
    return {"logs": logs}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("src.web.app:app", host="127.0.0.1", port=8000, reload=True)
