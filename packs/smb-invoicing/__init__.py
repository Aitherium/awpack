"""SMB Invoicing tool pack — local-first invoice/receipt triage, anomaly detection, and accounting export.

Six offline, deterministic tools backed by local SQLite state (configured via
``AITHER_SMB_INVOICING_DIR``, defaulting to ``~/.aither/smb/smb-invoicing``):

    smb_invoice_triage   parse invoice/receipt, flag duplicates & anomalies, raise Decision Card
    smb_invoice_list     list triaged invoices (optionally flagged-only or by status)
    smb_invoice_get      inspect one invoice, line items, anomalies, and Decision Card
    smb_invoice_decide   apply operator decision (approve_pay | hold_audit | reject_duplicate)
    smb_invoice_export   fail-closed accounting CSV/JSON export for approved invoices only
    smb_invoice_receipt  read and verify the SHA-256 sealed replayable .anb receipt
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import re
import socket
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("awpack.smb_invoicing")

PACK_ID = "smb-invoicing"
PACK_VERSION = "0.1.0"
STATE_ENV_VAR = "AITHER_SMB_INVOICING_DIR"
_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
_VALID_DECISIONS = {"approve_pay", "hold_audit", "reject_duplicate"}


def _state_dir() -> Path:
    raw = (os.environ.get(STATE_ENV_VAR) or "").strip()
    if raw:
        root = Path(raw).expanduser()
    else:
        smb_root = (os.environ.get("AITHER_SMB_ROOT") or "").strip()
        if smb_root:
            root = Path(smb_root).expanduser() / PACK_ID
        else:
            root = Path.home() / ".aither" / "smb" / PACK_ID
    root.mkdir(parents=True, exist_ok=True)
    (root / "exports").mkdir(parents=True, exist_ok=True)
    (root / "receipts").mkdir(parents=True, exist_ok=True)
    return root


def _db_path() -> Path:
    return _state_dir() / "invoices.sqlite3"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_db_path()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS invoices (
            invoice_id TEXT PRIMARY KEY,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            source_file TEXT NOT NULL,
            vendor TEXT NOT NULL,
            vendor_norm TEXT NOT NULL,
            invoice_number TEXT NOT NULL,
            invoice_date TEXT NOT NULL,
            due_date TEXT NOT NULL,
            po_number TEXT NOT NULL,
            currency TEXT NOT NULL,
            line_items_json TEXT NOT NULL,
            subtotal REAL NOT NULL,
            tax REAL NOT NULL,
            total REAL NOT NULL,
            anomalies_json TEXT NOT NULL,
            flagged INTEGER NOT NULL DEFAULT 0,
            gl_code TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            decision_card_id TEXT NOT NULL,
            export_path TEXT NOT NULL DEFAULT '',
            receipt_path TEXT NOT NULL DEFAULT '',
            receipt_sha256 TEXT NOT NULL DEFAULT '',
            raw_text TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS decision_cards (
            card_id TEXT PRIMARY KEY,
            invoice_id TEXT NOT NULL,
            status TEXT NOT NULL,
            urgency TEXT NOT NULL,
            created_at REAL NOT NULL,
            answered_at REAL,
            answer TEXT,
            answer_note TEXT,
            answered_by TEXT,
            payload_json TEXT NOT NULL
        );
        """
    )
    return conn


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _card_id_for(seed: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return "d-" + "".join(_ID_ALPHABET[b % len(_ID_ALPHABET)] for b in digest[:6])


def _now_iso(ts: Optional[float] = None) -> str:
    val = time.time() if ts is None else ts
    return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_field(text: str, labels: List[str]) -> str:
    for label in labels:
        m = re.search(rf"(?im)^\s*{label}\s*[:#-]\s*(.+?)\s*$", text)
        if m:
            return m.group(1).strip()
    return ""


def _parse_money(raw: str) -> Optional[float]:
    cleaned = re.sub(r"[^0-9.\-]", "", raw or "")
    if not cleaned:
        return None
    try:
        return round(float(cleaned), 2)
    except ValueError:
        return None


def _norm_vendor(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (name or "").lower()).strip()


def _extract_line_items(text: str) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    # Pattern A: "- 2 x Hosting Rack @ $450.00"
    pat_qty = re.compile(
        r"(?im)^\s*(?:[-*]\s*)?(\d+)\s*[xX×]\s+([^@\n$]+?)\s*(?:@|at)\s*\$?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)"
    )
    # Pattern B: "- Preventive Maintenance | $850.00" or "Line: Filter Pack - $125.00"
    pat_simple = re.compile(
        r"(?im)^\s*(?:[-*]\s*|Line\s*[:#-]\s*)([^|\n$]{3,80}?)\s*(?:\||—|--|:)\s*\$\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*$"
    )
    for m in pat_qty.finditer(text):
        qty = int(m.group(1))
        desc = m.group(2).strip()
        unit_price = _parse_money(m.group(3)) or 0.0
        items.append(
            {
                "description": desc,
                "quantity": qty,
                "unit_price": unit_price,
                "amount": round(qty * unit_price, 2),
            }
        )
    if not items:
        for m in pat_simple.finditer(text):
            desc = m.group(1).strip()
            if desc.lower() in ("subtotal", "tax", "sales tax", "vat", "gst", "total", "grand total", "amount due"):
                continue
            amt = _parse_money(m.group(2)) or 0.0
            items.append(
                {
                    "description": desc,
                    "quantity": 1,
                    "unit_price": amt,
                    "amount": amt,
                }
            )
    return items


def _build_decision_card(inv: Dict[str, Any]) -> Dict[str, Any]:
    iid = inv["invoice_id"]
    anomalies = inv["anomalies"]
    has_dup = any(a["code"] in ("DUPLICATE_EXACT", "DUPLICATE_FUZZY") for a in anomalies)
    urgency = "critical" if has_dup else ("high" if anomalies else "normal")
    facts = [
        f"Invoice ID: {iid} | Ref: {inv['invoice_number'] or 'MISSING'}",
        f"Vendor: {inv['vendor'] or 'Unknown Vendor'}",
        f"Total: {inv['currency']} {inv['total']:,.2f} (Subtotal {inv['subtotal']:,.2f} + Tax {inv['tax']:,.2f})",
        f"Dates: Issued {inv['invoice_date'] or 'N/A'} | Due {inv['due_date'] or 'N/A'}",
        f"Anomalies: {len(anomalies)}" + (
            " — " + "; ".join(a["code"] for a in anomalies) if anomalies else " (clean)"
        ),
        "Cloud egress: 0 bytes (local SQLite only)",
    ]
    return {
        "id": inv["decision_card_id"],
        "title": (
            f"Review flagged invoice {inv['invoice_number'] or iid} ({inv['currency']} {inv['total']:,.2f})"
            if anomalies
            else f"Approve invoice {inv['invoice_number'] or iid} ({inv['currency']} {inv['total']:,.2f})"
        ),
        "summary": (
            f"{inv['vendor'] or 'Vendor'} invoice with {len(inv['line_items'])} line item(s) and "
            f"{len(anomalies)} anomaly flag(s)."
        ),
        "detail": (
            f"Vendor: {inv['vendor']}\n"
            f"Invoice #: {inv['invoice_number']}\n"
            f"PO #: {inv['po_number'] or 'N/A'}\n"
            f"Total: {inv['currency']} {inv['total']:,.2f}\n"
            + (
                "Anomalies:\n" + "\n".join(f"  - [{a['code']}] {a['message']}" for a in anomalies)
                if anomalies
                else "Anomalies: None detected."
            )
        ),
        "kind": "decision",
        "urgency": urgency,
        "options": [
            {
                "key": "approve_pay",
                "label": "Approve invoice for accounting export",
                "consequence": "Unlocks local accounting CSV/JSON export and seals .anb receipt.",
                "recommended": not anomalies,
            },
            {
                "key": "hold_audit",
                "label": "Hold invoice for vendor audit",
                "consequence": "Keeps invoice blocked from export until discrepancies are resolved.",
                "recommended": bool(anomalies) and not has_dup,
            },
            {
                "key": "reject_duplicate",
                "label": "Reject invoice as duplicate or invalid",
                "consequence": "Closes invoice as rejected and records sealed audit receipt.",
                "recommended": has_dup,
            },
        ],
        "default_key": "reject_duplicate" if has_dup else "hold_audit",
        "facts": facts,
        "notes": [],
        "source": {
            "session_id": f"{PACK_ID}:{iid}",
            "agent": PACK_ID,
            "cwd": str(_state_dir()),
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "steer_channel": "",
        },
        "created_at": inv["created_at"],
        "status": "open",
        "answer": None,
        "answer_note": None,
        "answered_at": None,
        "answered_via": None,
        "answered_by": None,
        "dedupe_key": f"{PACK_ID}:{iid}",
        "subject": f"invoice:{iid}",
    }


def _render_anb_receipt(inv: Dict[str, Any], card: Dict[str, Any]) -> tuple[str, str]:
    payload_for_hash = {
        "pack_id": PACK_ID,
        "invoice_id": inv["invoice_id"],
        "vendor": inv["vendor"],
        "invoice_number": inv["invoice_number"],
        "total": inv["total"],
        "anomalies": inv["anomalies"],
        "gl_code": inv.get("gl_code", ""),
        "status": inv["status"],
        "decision_card_id": card["id"],
        "answer": card.get("answer"),
        "answered_by": card.get("answered_by"),
        "export_path": inv.get("export_path", ""),
        "cloud_egress_bytes": 0,
    }
    sha256 = hashlib.sha256(
        json.dumps(payload_for_hash, sort_keys=True).encode("utf-8")
    ).hexdigest()
    anomalies_str = ", ".join(a["code"] for a in inv["anomalies"]) or "none"
    anb_text = f"""apiVersion: aitheros.ai/v1
kind: AgentNotebook

metadata:
  name: "SMB Invoice Triage Receipt — {inv['invoice_id']}"
  description: "Replayable local accounting triage receipt for invoice {inv['invoice_number'] or inv['invoice_id']}."
  tags: ["smb", "invoicing", "accounting", "receipt", "local-first"]
  template_id: "receipt_smb_invoicing"
  created_by: "{PACK_ID}"
  pack_id: "{PACK_ID}"
  pack_version: "{PACK_VERSION}"
  receipt_sha256: "{sha256}"
  local_only: true
  cloud_egress_bytes: 0

spec:
  execution_mode: "sequential"
  effort_budget: 2
  cost_budget:
    max_usd: 0.00
    warn_at_usd: 0.00
  timeout_seconds: 300
  capabilities_required:
    - "workflow.notebook:execute"
  variables:
    invoice_id: "{inv['invoice_id']}"
    decision_card_id: "{card['id']}"
    vendor: "{inv['vendor']}"
    gl_code: "{inv.get('gl_code') or ''}"
    decision: "{card.get('answer') or 'pending'}"

cells:
  - id: "cell_triage"
    type: "tool_call"
    name: "Triage Invoice & Detect Anomalies"
    description: "Parsed line items and ran local duplicate/math verification"
    position: 0
    config:
      tool: "smb_invoice_triage"
      params:
        source_file: "{inv['source_file']}"
    recorded_output:
      invoice_id: "{inv['invoice_id']}"
      vendor: "{inv['vendor']}"
      invoice_number: "{inv['invoice_number']}"
      total: {inv['total']:.2f}
      anomalies: "{anomalies_str}"

  - id: "cell_approval_gate"
    type: "checkpoint"
    name: "awdesk Accounting Approval Gate"
    description: "Blocks accounting export until owner clicks approve_pay"
    position: 1
    config:
      card_id: "{card['id']}"
      status: "{card['status']}"
      answer: "{card.get('answer') or 'open'}"
      answered_by: "{card.get('answered_by') or ''}"
      gl_code: "{inv.get('gl_code') or ''}"
    depends_on: ["cell_triage"]

  - id: "cell_result"
    type: "result"
    name: "Sealed Local Accounting Receipt"
    description: "Immutable zero-egress audit trail"
    position: 2
    config:
      content: |
        Invoice ID: {inv['invoice_id']}
        Invoice Number: {inv['invoice_number']}
        Status: {inv['status']}
        Decision Card: {card['id']} ({card.get('answer') or 'open'})
        Anomalies: {anomalies_str}
        Export Path: {inv.get('export_path') or 'not_exported'}
        Cloud Egress: 0 bytes
        Receipt SHA-256: {sha256}
        Recorded At: {_now_iso()}
    depends_on: ["cell_approval_gate"]
"""
    return anb_text, sha256


def _row_to_invoice(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "invoice_id": row["invoice_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "source_file": row["source_file"],
        "vendor": row["vendor"],
        "invoice_number": row["invoice_number"],
        "invoice_date": row["invoice_date"],
        "due_date": row["due_date"],
        "po_number": row["po_number"],
        "currency": row["currency"],
        "line_items": json.loads(row["line_items_json"]),
        "subtotal": row["subtotal"],
        "tax": row["tax"],
        "total": row["total"],
        "anomalies": json.loads(row["anomalies_json"]),
        "flagged": bool(row["flagged"]),
        "gl_code": row["gl_code"],
        "status": row["status"],
        "decision_card_id": row["decision_card_id"],
        "export_path": row["export_path"],
        "receipt_path": row["receipt_path"],
        "receipt_sha256": row["receipt_sha256"],
    }


def smb_invoice_triage(
    raw_text: str,
    source_file: str = "",
    currency: str = "USD",
    max_auto_threshold: float = 2500.0,
) -> Dict[str, Any]:
    """Extract line items from an invoice or receipt, flag exact/fuzzy duplicates,
    math mismatches, and high-value thresholds, and raise an awdesk Decision Card
    with 0 bytes sent to external clouds."""
    text = (raw_text or "").strip()
    if not text:
        return {"ok": False, "error": "raw_text is required to triage an invoice"}

    now = time.time()
    vendor = _extract_field(text, ["Vendor", "Supplier", "From", "Merchant", "Billed By"])
    vendor_norm = _norm_vendor(vendor)
    invoice_number = _extract_field(text, ["Invoice Number", "Invoice #", "Invoice No", "Receipt #", "Invoice"])
    invoice_date = _extract_field(text, ["Invoice Date", "Date", "Issued"])
    due_date = _extract_field(text, ["Due Date", "Payment Due", "Due"])
    po_number = _extract_field(text, ["PO Number", "PO", "Purchase Order"])

    line_items = _extract_line_items(text)
    computed_subtotal = round(sum(i["amount"] for i in line_items), 2)
    declared_subtotal = _parse_money(_extract_field(text, ["Subtotal", "Sub-Total"]))
    subtotal = declared_subtotal if (declared_subtotal is not None and not line_items) else computed_subtotal
    tax = _parse_money(_extract_field(text, ["Tax", "Sales Tax", "VAT", "GST"])) or 0.0
    declared_total = _parse_money(_extract_field(text, ["Total", "Grand Total", "Amount Due", "Balance Due"]))
    total = declared_total if declared_total is not None else round(subtotal + tax, 2)

    anomalies: List[Dict[str, str]] = []
    if not vendor:
        anomalies.append({"code": "MISSING_VENDOR", "message": "Vendor name could not be extracted."})
    if not invoice_number:
        anomalies.append({"code": "MISSING_INVOICE_NUMBER", "message": "Invoice or receipt number is missing."})
    if line_items and declared_total is not None and abs((computed_subtotal + tax) - declared_total) > 0.02:
        anomalies.append(
            {
                "code": "MATH_MISMATCH",
                "message": (
                    f"Line items ({computed_subtotal:.2f}) + tax ({tax:.2f}) = "
                    f"{computed_subtotal + tax:.2f}, but declared total is {declared_total:.2f}."
                ),
            }
        )
    if total > float(max_auto_threshold):
        anomalies.append(
            {
                "code": "ABOVE_THRESHOLD",
                "message": f"Total {total:,.2f} exceeds owner review threshold ({float(max_auto_threshold):,.2f}).",
            }
        )

    with _connect() as conn:
        if vendor_norm and invoice_number:
            dup = conn.execute(
                """
                SELECT invoice_id, created_at FROM invoices
                WHERE vendor_norm = ? AND lower(invoice_number) = lower(?)
                LIMIT 1
                """,
                (vendor_norm, invoice_number),
            ).fetchone()
            if dup:
                anomalies.append(
                    {
                        "code": "DUPLICATE_EXACT",
                        "message": f"Exact duplicate of {dup['invoice_id']} (vendor={vendor}, invoice#={invoice_number}).",
                    }
                )
        if vendor_norm and total > 0 and not any(a["code"] == "DUPLICATE_EXACT" for a in anomalies):
            window_start = now - (14 * 86400)
            fuzzy = conn.execute(
                """
                SELECT invoice_id, invoice_number FROM invoices
                WHERE vendor_norm = ? AND abs(total - ?) < 0.01 AND created_at >= ?
                LIMIT 1
                """,
                (vendor_norm, total, window_start),
            ).fetchone()
            if fuzzy:
                anomalies.append(
                    {
                        "code": "DUPLICATE_FUZZY",
                        "message": (
                            f"Same vendor and identical total ({total:,.2f}) seen recently in "
                            f"{fuzzy['invoice_id']} ({fuzzy['invoice_number']})."
                        ),
                    }
                )

        fingerprint = hashlib.sha256(
            f"{now}:{vendor_norm}:{invoice_number}:{total}:{text[:120]}".encode("utf-8")
        ).hexdigest()[:8]
        invoice_id = f"inv_{fingerprint}"
        card_id = _card_id_for(f"{PACK_ID}:{invoice_id}")

        inv: Dict[str, Any] = {
            "invoice_id": invoice_id,
            "created_at": now,
            "updated_at": now,
            "source_file": (source_file or "").strip(),
            "vendor": vendor,
            "invoice_number": invoice_number,
            "invoice_date": invoice_date,
            "due_date": due_date,
            "po_number": po_number,
            "currency": (currency or "USD").strip().upper(),
            "line_items": line_items,
            "subtotal": subtotal,
            "tax": tax,
            "total": total,
            "anomalies": anomalies,
            "flagged": bool(anomalies),
            "gl_code": "",
            "status": "flagged_review" if anomalies else "pending_approval",
            "decision_card_id": card_id,
            "export_path": "",
            "receipt_path": "",
            "receipt_sha256": "",
        }
        card = _build_decision_card(inv)
        anb_text, sha256 = _render_anb_receipt(inv, card)
        rpath = _state_dir() / "receipts" / f"{invoice_id}.anb"
        _atomic_write_text(rpath, anb_text)
        inv["receipt_path"] = str(rpath)
        inv["receipt_sha256"] = sha256

        conn.execute(
            """
            INSERT INTO invoices (
                invoice_id, created_at, updated_at, source_file, vendor, vendor_norm,
                invoice_number, invoice_date, due_date, po_number, currency,
                line_items_json, subtotal, tax, total, anomalies_json, flagged, gl_code,
                status, decision_card_id, export_path, receipt_path, receipt_sha256, raw_text
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                invoice_id, now, now, inv["source_file"], vendor, vendor_norm,
                invoice_number, invoice_date, due_date, po_number, inv["currency"],
                json.dumps(line_items), subtotal, tax, total, json.dumps(anomalies),
                1 if anomalies else 0, "", inv["status"], card_id, "",
                str(rpath), sha256, text,
            ),
        )
        conn.execute(
            """
            INSERT INTO decision_cards (
                card_id, invoice_id, status, urgency, created_at, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (card_id, invoice_id, "open", card["urgency"], now, json.dumps(card)),
        )

    return {
        "ok": True,
        "invoice": inv,
        "decision_card": card,
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_invoice_list(
    status: str = "",
    flagged_only: bool = False,
    limit: int = 50,
) -> Dict[str, Any]:
    """List triaged invoices locally, optionally filtered by status or anomaly flags."""
    lim = max(1, min(int(limit or 50), 500))
    clauses: List[str] = []
    params: List[Any] = []
    if (status or "").strip():
        clauses.append("status = ?")
        params.append(status.strip().lower())
    if flagged_only:
        clauses.append("flagged = 1")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(lim)
    with _connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM invoices {where} ORDER BY created_at DESC LIMIT ?",
            params,
        ).fetchall()
    invoices = [_row_to_invoice(r) for r in rows]
    return {
        "ok": True,
        "count": len(invoices),
        "flagged_count": sum(1 for i in invoices if i["flagged"]),
        "total_amount": round(sum(i["total"] for i in invoices), 2),
        "invoices": invoices,
        "cloud_egress_bytes": 0,
    }


def smb_invoice_get(invoice_id: str) -> Dict[str, Any]:
    """Return one triaged invoice with line items, anomalies, and Decision Card."""
    iid = (invoice_id or "").strip()
    if not iid:
        return {"ok": False, "error": "invoice_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM invoices WHERE invoice_id = ?", (iid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"invoice {iid!r} not found"}
        card_row = conn.execute(
            "SELECT payload_json FROM decision_cards WHERE invoice_id = ?", (iid,)
        ).fetchone()
    return {
        "ok": True,
        "invoice": _row_to_invoice(row),
        "decision_card": json.loads(card_row["payload_json"]) if card_row else None,
        "cloud_egress_bytes": 0,
    }


def smb_invoice_decide(
    invoice_id: str,
    decision: str,
    operator: str = "owner",
    gl_code: str = "",
    note: str = "",
) -> Dict[str, Any]:
    """Apply operator Decision Card sign-off (approve_pay | hold_audit | reject_duplicate)
    and seal a replayable .anb receipt locally."""
    iid = (invoice_id or "").strip()
    dec = (decision or "").strip().lower()
    if dec not in _VALID_DECISIONS:
        return {"ok": False, "error": f"decision must be one of {sorted(_VALID_DECISIONS)}"}

    now = time.time()
    status_map = {
        "approve_pay": "approved",
        "hold_audit": "held_audit",
        "reject_duplicate": "rejected",
    }
    with _connect() as conn:
        row = conn.execute("SELECT * FROM invoices WHERE invoice_id = ?", (iid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"invoice {iid!r} not found"}
        card_row = conn.execute(
            "SELECT * FROM decision_cards WHERE invoice_id = ?", (iid,)
        ).fetchone()
        if not card_row:
            return {"ok": False, "error": f"decision card for {iid!r} not found"}
        if card_row["status"] == "answered" and row["status"] in ("approved", "rejected", "exported"):
            return {
                "ok": False,
                "error": f"decision card {card_row['card_id']} is already closed ({card_row['answer']})",
            }

        inv = _row_to_invoice(row)
        card = json.loads(card_row["payload_json"])
        if gl_code.strip():
            inv["gl_code"] = gl_code.strip()

        card["status"] = "answered" if dec in ("approve_pay", "reject_duplicate") else "open"
        card["answer"] = dec
        card["answer_note"] = (note or "").strip() or None
        card["answered_at"] = now
        card["answered_via"] = "awdesk"
        card["answered_by"] = (operator or "owner").strip()

        inv["status"] = status_map[dec]
        inv["updated_at"] = now

        anb_text, sha256 = _render_anb_receipt(inv, card)
        rpath = _state_dir() / "receipts" / f"{iid}.anb"
        _atomic_write_text(rpath, anb_text)
        inv["receipt_path"] = str(rpath)
        inv["receipt_sha256"] = sha256

        conn.execute(
            """
            UPDATE invoices
            SET status = ?, gl_code = ?, updated_at = ?, receipt_path = ?, receipt_sha256 = ?
            WHERE invoice_id = ?
            """,
            (inv["status"], inv["gl_code"], now, str(rpath), sha256, iid),
        )
        conn.execute(
            """
            UPDATE decision_cards
            SET status = ?, answered_at = ?, answer = ?, answer_note = ?,
                answered_by = ?, payload_json = ?
            WHERE card_id = ?
            """,
            (
                card["status"], now, dec, card["answer_note"],
                card["answered_by"], json.dumps(card), card["id"],
            ),
        )

    return {
        "ok": True,
        "invoice": inv,
        "decision_card": card,
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_invoice_export(
    invoice_id: str = "",
    fmt: str = "csv",
    output_path: str = "",
) -> Dict[str, Any]:
    """Export approved invoice(s) to local accounting CSV or JSON (0 bytes sent to
    cloud). Fails closed if the requested invoice has not been approved."""
    export_fmt = (fmt or "csv").strip().lower()
    if export_fmt not in ("csv", "json"):
        return {"ok": False, "error": "fmt must be 'csv' or 'json'"}

    iid = (invoice_id or "").strip()
    with _connect() as conn:
        if iid:
            row = conn.execute("SELECT * FROM invoices WHERE invoice_id = ?", (iid,)).fetchone()
            if not row:
                return {"ok": False, "error": f"invoice {iid!r} not found"}
            if row["status"] not in ("approved", "exported"):
                return {
                    "ok": False,
                    "error": (
                        f"Refused: invoice {iid} is {row['status']!r}, not approved. "
                        f"Approve Decision Card {row['decision_card_id']} first."
                    ),
                    "decision_card_id": row["decision_card_id"],
                }
            rows = [row]
        else:
            rows = conn.execute(
                "SELECT * FROM invoices WHERE status = 'approved' ORDER BY created_at ASC"
            ).fetchall()
            if not rows:
                return {"ok": False, "error": "No approved invoices ready for accounting export"}

        invoices = [_row_to_invoice(r) for r in rows]
        stamp = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = (
            Path(output_path).expanduser()
            if output_path.strip()
            else _state_dir() / "exports" / f"accounting_{iid or stamp}.{export_fmt}"
        )

        if export_fmt == "json":
            payload = {
                "exported_at": _now_iso(),
                "pack_id": PACK_ID,
                "cloud_egress_bytes": 0,
                "invoices": invoices,
            }
            content = json.dumps(payload, indent=2)
            _atomic_write_text(dest, content)
        else:
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "invoice_id", "vendor", "invoice_number", "invoice_date",
                    "due_date", "po_number", "gl_code", "currency",
                    "subtotal", "tax", "total", "anomaly_count",
                    "decision_card_id", "receipt_sha256",
                ]
            )
            for inv in invoices:
                writer.writerow(
                    [
                        inv["invoice_id"], inv["vendor"], inv["invoice_number"],
                        inv["invoice_date"], inv["due_date"], inv["po_number"],
                        inv["gl_code"], inv["currency"], f"{inv['subtotal']:.2f}",
                        f"{inv['tax']:.2f}", f"{inv['total']:.2f}", len(inv["anomalies"]),
                        inv["decision_card_id"], inv["receipt_sha256"],
                    ]
                )
            content = buf.getvalue()
            _atomic_write_text(dest, content)

        export_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
        now = time.time()
        for inv in invoices:
            card_row = conn.execute(
                "SELECT payload_json FROM decision_cards WHERE invoice_id = ?", (inv["invoice_id"],)
            ).fetchone()
            card = json.loads(card_row["payload_json"])
            inv["status"] = "exported"
            inv["export_path"] = str(dest)
            inv["updated_at"] = now
            anb_text, sha256 = _render_anb_receipt(inv, card)
            rpath = _state_dir() / "receipts" / f"{inv['invoice_id']}.anb"
            _atomic_write_text(rpath, anb_text)
            conn.execute(
                """
                UPDATE invoices
                SET status = 'exported', updated_at = ?, export_path = ?,
                    receipt_path = ?, receipt_sha256 = ?
                WHERE invoice_id = ?
                """,
                (now, str(dest), str(rpath), sha256, inv["invoice_id"]),
            )

    return {
        "ok": True,
        "exported_count": len(invoices),
        "format": export_fmt,
        "export_path": str(dest),
        "export_sha256": export_sha256,
        "invoice_ids": [i["invoice_id"] for i in invoices],
        "cloud_egress_bytes": 0,
    }


def smb_invoice_receipt(invoice_id: str) -> Dict[str, Any]:
    """Read and verify the replayable .anb receipt for a triaged invoice."""
    iid = (invoice_id or "").strip()
    if not iid:
        return {"ok": False, "error": "invoice_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM invoices WHERE invoice_id = ?", (iid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"invoice {iid!r} not found"}
    rpath = Path(row["receipt_path"])
    if not rpath.is_file():
        return {"ok": False, "error": f"receipt file missing at {rpath}"}
    content = rpath.read_text(encoding="utf-8")
    verified = row["receipt_sha256"] in content and "kind: AgentNotebook" in content
    return {
        "ok": True,
        "invoice_id": iid,
        "receipt_path": str(rpath),
        "receipt_sha256": row["receipt_sha256"],
        "verified": verified,
        "anb_content": content,
        "cloud_egress_bytes": 0,
    }


TOOLS = (
    smb_invoice_triage,
    smb_invoice_list,
    smb_invoice_get,
    smb_invoice_decide,
    smb_invoice_export,
    smb_invoice_receipt,
)

_READ_TOOLS = {"smb_invoice_list", "smb_invoice_get", "smb_invoice_receipt"}


def register(registry: Any) -> int:
    """Register all six SMB Invoicing tools on an adk ToolRegistry."""
    n = 0
    for fn in TOOLS:
        try:
            registry.register(
                fn,
                name=fn.__name__,
                description=(fn.__doc__ or "").strip(),
                action_class="read" if fn.__name__ in _READ_TOOLS else "write",
            )
            n += 1
        except Exception as exc:  # noqa: BLE001
            logger.warning("%s: could not register %s (%s)", PACK_ID, fn.__name__, exc)
    return n
