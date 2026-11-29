"""
SQLite Database Storage for Documents, Recipients, Codewords, and Audit Logs.
"""

import sqlite3
import json
from datetime import datetime
from typing import Dict, List, Any, Optional
from pathlib import Path
from src.config import DB_PATH
from src.core.rs_codec import encode_codeword_frame
from src.core.bit_stream import bytes_to_bits


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    """Returns a connection to the SQLite database with Row factory."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    """Initializes tables in the SQLite database."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS documents (
                doc_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                owner_key TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS recipients (
                recipient_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT,
                department TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS doc_recipients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id TEXT NOT NULL,
                recipient_id TEXT NOT NULL,
                codeword_hex TEXT NOT NULL,
                fingerprinted_text TEXT,
                pdf_path TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (doc_id) REFERENCES documents(doc_id),
                FOREIGN KEY (recipient_id) REFERENCES recipients(recipient_id)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS investigation_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id TEXT,
                leaked_preview TEXT,
                verdict TEXT NOT NULL,
                identified_leaker TEXT,
                confidence_pct REAL,
                margin REAL,
                details_json TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()


def save_document(doc_id: str, title: str, content: str, owner_key: str) -> None:
    """Save or update document record."""
    with get_connection() as conn:
        conn.execute("""
            INSERT OR REPLACE INTO documents (doc_id, title, content, owner_key)
            VALUES (?, ?, ?, ?)
        """, (doc_id, title, content, owner_key))
        conn.commit()


def get_document(doc_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve document by doc_id."""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()
        return dict(row) if row else None


def list_documents() -> List[Dict[str, Any]]:
    """List all registered documents."""
    with get_connection() as conn:
        rows = conn.execute("SELECT doc_id, title, created_at FROM documents ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]


def save_recipient_distribution(
    doc_id: str,
    recipient_id: str,
    name: str,
    email: str,
    codeword_hex: str,
    fingerprinted_text: str,
    pdf_path: str = ""
) -> None:
    """Saves recipient and their fingerprinted document artifact."""
    with get_connection() as conn:
        conn.execute("""
            INSERT OR REPLACE INTO recipients (recipient_id, name, email)
            VALUES (?, ?, ?)
        """, (recipient_id, name, email))

        conn.execute("""
            INSERT OR REPLACE INTO doc_recipients 
            (doc_id, recipient_id, codeword_hex, fingerprinted_text, pdf_path)
            VALUES (?, ?, ?, ?, ?)
        """, (doc_id, recipient_id, codeword_hex, fingerprinted_text, pdf_path))
        conn.commit()


def get_all_recipients_for_doc(doc_id: str) -> Dict[str, Dict[str, Any]]:
    """
    Returns dictionary of registered recipients for a document,
    formatted as {recipient_id: {...details...}} ready for the tracing engine.
    """
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT dr.recipient_id, r.name, r.email, dr.codeword_hex, dr.fingerprinted_text, dr.pdf_path
            FROM doc_recipients dr
            JOIN recipients r ON dr.recipient_id = r.recipient_id
            WHERE dr.doc_id = ?
        """, (doc_id,)).fetchall()

        registry = {}
        for r in rows:
            r_id = r["recipient_id"]
            c_hex = r["codeword_hex"]
            c_bytes = bytes.fromhex(c_hex)
            c_bits = "".join(f"{b:08b}" for b in c_bytes)
            registry[r_id] = {
                "id": r_id,
                "name": r["name"],
                "email": r["email"],
                "codeword_hex": c_hex,
                "codeword_bytes": c_bytes,
                "codeword_bits": c_bits,
                # The carriers embed the RS frame (sync + codeword + parity), not the
                # bare codeword, so tracing must be able to match against the frame too.
                "framed_bits": bytes_to_bits(encode_codeword_frame(c_bytes)),
                "fingerprinted_text": r["fingerprinted_text"],
                "pdf_path": r["pdf_path"],
            }
        return registry


def get_recipient_distribution(doc_id: str, recipient_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve specific recipient's fingerprinted artifact."""
    with get_connection() as conn:
        row = conn.execute("""
            SELECT dr.*, r.name, r.email
            FROM doc_recipients dr
            JOIN recipients r ON dr.recipient_id = r.recipient_id
            WHERE dr.doc_id = ? AND dr.recipient_id = ?
        """, (doc_id, recipient_id)).fetchone()
        return dict(row) if row else None


def log_investigation(
    doc_id: str,
    leaked_preview: str,
    verdict: str,
    identified_leaker: Optional[str],
    confidence_pct: float,
    margin: float,
    details: Dict[str, Any]
) -> int:
    """Logs an investigation incident into the audit table."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO investigation_logs 
            (doc_id, leaked_preview, verdict, identified_leaker, confidence_pct, margin, details_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            doc_id,
            leaked_preview[:200],
            verdict,
            identified_leaker or "None",
            confidence_pct,
            margin,
            json.dumps(details)
        ))
        conn.commit()
        return cursor.lastrowid


def get_investigation_logs(limit: int = 50) -> List[Dict[str, Any]]:
    """Retrieve recent investigation logs."""
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT * FROM investigation_logs ORDER BY created_at DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]
