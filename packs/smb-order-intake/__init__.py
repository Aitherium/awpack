"""SMB Order Intake tool pack — local-first quote/order extraction, awdesk gate, and .anb receipts.

Six offline, deterministic tools backed by local SQLite state (configured via
``AITHER_SMB_ORDER_INTAKE_DIR``, defaulting to ``~/.aither/smb/smb-order-intake``):

    smb_order_extract  parse email/PDF/form text into structured order JSON + Decision Card
    smb_order_list     list local orders filtered by status
    smb_order_get      inspect one order, its line items, Decision Card, and receipt
    smb_order_decide   apply operator approval/hold/reject on the awdesk Decision Card
    smb_order_export   fail-closed CSV or ERP JSON export for approved orders only
    smb_order_receipt  read and verify the SHA-256 sealed replayable .anb receipt
"""

from __future__ import annotations

import csv
import hashlib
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

logger = logging.getLogger("awpack.smb_order_intake")

PACK_ID = "smb-order-intake"
PACK_VERSION = "0.1.0"
STATE_ENV_VAR = "AITHER_SMB_ORDER_INTAKE_DIR"
_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
_VALID_DECISIONS = {"approve", "hold", "reject"}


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
    return _state_dir() / "orders.sqlite3"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_db_path()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS orders (
            order_id TEXT PRIMARY KEY,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            source_channel TEXT NOT NULL,
            source_ref TEXT NOT NULL,
            customer_name TEXT NOT NULL,
            customer_email TEXT NOT NULL,
            company TEXT NOT NULL,
            po_number TEXT NOT NULL,
            requested_delivery TEXT NOT NULL,
            shipping_address TEXT NOT NULL,
            currency TEXT NOT NULL,
            line_items_json TEXT NOT NULL,
            subtotal REAL NOT NULL,
            tax REAL NOT NULL,
            total REAL NOT NULL,
            confidence REAL NOT NULL,
            warnings_json TEXT NOT NULL,
            status TEXT NOT NULL,
            decision_card_id TEXT NOT NULL,
            export_path TEXT NOT NULL DEFAULT '',
            receipt_path TEXT NOT NULL DEFAULT '',
            receipt_sha256 TEXT NOT NULL DEFAULT '',
            raw_text TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS decision_cards (
            card_id TEXT PRIMARY KEY,
            order_id TEXT NOT NULL,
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
    chars = [_ID_ALPHABET[b % len(_ID_ALPHABET)] for b in digest[:6]]
    return "d-" + "".join(chars)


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


def _extract_line_items(text: str) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    # Pattern 1: "3 x Widget Pro (SKU-100) @ $45.00" or "- 5x Valve Kit @ 120.00"
    pat_qty_at = re.compile(
        r"(?im)^\s*(?:[-*]\s*)?(\d+)\s*[xX×]\s+([^@\n$]+?)\s*(?:@|at)\s*\$?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)"
    )
    # Pattern 2: "SKU-100 | Widget Pro | qty: 3 | price: $45.00"
    pat_pipe = re.compile(
        r"(?im)^\s*([A-Z0-9][A-Z0-9._-]{1,24})\s*\|\s*([^|]+?)\s*\|\s*(?:qty\s*[:=]?\s*)?(\d+)\s*\|\s*(?:unit\s*price|price)?\s*[:=]?\s*\$?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)"
    )
    for m in pat_pipe.finditer(text):
        sku = m.group(1).strip()
        desc = m.group(2).strip()
        qty = int(m.group(3))
        unit_price = _parse_money(m.group(4)) or 0.0
        items.append(
            {
                "sku": sku,
                "description": desc,
                "quantity": qty,
                "unit_price": unit_price,
                "line_total": round(qty * unit_price, 2),
            }
        )
    if not items:
        for idx, m in enumerate(pat_qty_at.finditer(text), start=1):
            qty = int(m.group(1))
            desc_raw = m.group(2).strip()
            unit_price = _parse_money(m.group(3)) or 0.0
            sku_match = re.search(r"\b([A-Z]{2,6}-[A-Z0-9-]{2,16})\b", desc_raw)
            sku = sku_match.group(1) if sku_match else f"ITEM-{idx:03d}"
            desc = re.sub(r"\s*\(" + re.escape(sku) + r"\)\s*", " ", desc_raw).strip(" -()")
            items.append(
                {
                    "sku": sku,
                    "description": desc or desc_raw,
                    "quantity": qty,
                    "unit_price": unit_price,
                    "line_total": round(qty * unit_price, 2),
                }
            )
    return items


def _build_decision_card(order: Dict[str, Any]) -> Dict[str, Any]:
    order_id = order["order_id"]
    card_id = order["decision_card_id"]
    warnings = order["warnings"]
    urgency = "high" if (warnings or order["total"] >= 5000.0) else "normal"
    facts = [
        f"Order ID: {order_id}",
        f"Customer: {order['customer_name'] or 'Unknown'} ({order['company'] or 'Individual'})",
        f"PO/Ref: {order['po_number'] or 'None provided'}",
        f"Items: {len(order['line_items'])} line(s) | Total: {order['currency']} {order['total']:,.2f}",
        f"Confidence: {int(round(order['confidence'] * 100))}%",
        "Cloud egress: 0 bytes (local SQLite only)",
    ]
    if warnings:
        facts.append("Warnings: " + "; ".join(warnings))
    return {
        "id": card_id,
        "title": f"Approve inbound order {order_id} ({order['currency']} {order['total']:,.2f})",
        "summary": (
            f"{order['company'] or order['customer_name'] or 'Customer'} submitted "
            f"{len(order['line_items'])} line item(s) via {order['source_channel']}."
        ),
        "detail": (
            f"Customer: {order['customer_name']} <{order['customer_email']}>\n"
            f"PO Number: {order['po_number'] or 'N/A'}\n"
            f"Delivery: {order['requested_delivery'] or 'Not specified'}\n"
            f"Ship To: {order['shipping_address'] or 'Not specified'}\n"
            f"Subtotal: {order['currency']} {order['subtotal']:,.2f} | "
            f"Tax: {order['currency']} {order['tax']:,.2f} | "
            f"Total: {order['currency']} {order['total']:,.2f}"
        ),
        "kind": "decision",
        "urgency": urgency,
        "options": [
            {
                "key": "approve",
                "label": "Approve order for ERP export",
                "consequence": "Marks order approved and unlocks local CSV/ERP JSON export.",
                "recommended": not warnings,
            },
            {
                "key": "hold",
                "label": "Hold for manual verification",
                "consequence": "Keeps order paused locally; blocks export until clarified.",
                "recommended": bool(warnings),
            },
            {
                "key": "reject",
                "label": "Reject order",
                "consequence": "Closes order as rejected and records a sealed .anb receipt.",
                "recommended": False,
            },
        ],
        "default_key": "hold",
        "facts": facts,
        "notes": [],
        "source": {
            "session_id": f"{PACK_ID}:{order_id}",
            "agent": PACK_ID,
            "cwd": str(_state_dir()),
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "steer_channel": "",
        },
        "created_at": order["created_at"],
        "status": "open",
        "answer": None,
        "answer_note": None,
        "answered_at": None,
        "answered_via": None,
        "answered_by": None,
        "dedupe_key": f"{PACK_ID}:{order_id}",
        "subject": f"order:{order_id}",
    }


def _render_anb_receipt(order: Dict[str, Any], card: Dict[str, Any]) -> tuple[str, str]:
    payload_for_hash = {
        "pack_id": PACK_ID,
        "order_id": order["order_id"],
        "po_number": order["po_number"],
        "customer_email": order["customer_email"],
        "line_items": order["line_items"],
        "total": order["total"],
        "status": order["status"],
        "decision_card_id": card["id"],
        "answer": card.get("answer"),
        "answered_by": card.get("answered_by"),
        "export_path": order.get("export_path", ""),
        "cloud_egress_bytes": 0,
    }
    sha256 = hashlib.sha256(
        json.dumps(payload_for_hash, sort_keys=True).encode("utf-8")
    ).hexdigest()
    lines_json = json.dumps(order["line_items"], indent=2)
    indented_lines = "\n".join("        " + ln for ln in lines_json.splitlines())
    anb_text = f"""apiVersion: aitheros.ai/v1
kind: AgentNotebook

metadata:
  name: "SMB Order Intake Receipt — {order['order_id']}"
  description: "Replayable local execution receipt for inbound order {order['order_id']}."
  tags: ["smb", "order-intake", "receipt", "local-first"]
  template_id: "receipt_smb_order_intake"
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
    order_id: "{order['order_id']}"
    decision_card_id: "{card['id']}"
    operator: "{card.get('answered_by') or 'pending'}"
    decision: "{card.get('answer') or 'pending'}"
    export_path: {json.dumps(str(order.get('export_path') or ''))}

cells:
  - id: "cell_extract"
    type: "tool_call"
    name: "Extract Structured Order"
    description: "Parsed inbound {order['source_channel']} order locally with zero cloud egress"
    position: 0
    config:
      tool: "smb_order_extract"
      params:
        source_channel: "{order['source_channel']}"
        source_ref: "{order['source_ref']}"
    output_variable: "extracted_order"
    recorded_output:
      order_id: "{order['order_id']}"
      customer_name: "{order['customer_name']}"
      company: "{order['company']}"
      po_number: "{order['po_number']}"
      currency: "{order['currency']}"
      total: {order['total']:.2f}
      line_items_json: |
{indented_lines}

  - id: "cell_decision_gate"
    type: "checkpoint"
    name: "awdesk Decision Card Approval Gate"
    description: "Nothing exports without explicit operator click"
    position: 1
    config:
      card_id: "{card['id']}"
      status: "{card['status']}"
      answer: "{card.get('answer') or 'open'}"
      answered_by: "{card.get('answered_by') or ''}"
      answered_at: "{_now_iso(card['answered_at']) if card.get('answered_at') else ''}"
      note: "{(card.get('answer_note') or '').replace('"', "'")}"
    depends_on: ["cell_extract"]

  - id: "cell_receipt_result"
    type: "result"
    name: "Sealed Local Receipt"
    description: "Immutable local audit record"
    position: 2
    config:
      content: |
        Order ID: {order['order_id']}
        Status: {order['status']}
        Decision Card: {card['id']} ({card.get('answer') or 'open'})
        Export Path: {order.get('export_path') or 'not_exported'}
        Cloud Egress: 0 bytes
        Receipt SHA-256: {sha256}
        Recorded At: {_now_iso()}
    depends_on: ["cell_decision_gate"]
"""
    return anb_text, sha256


def _row_to_order(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "order_id": row["order_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "source_channel": row["source_channel"],
        "source_ref": row["source_ref"],
        "customer_name": row["customer_name"],
        "customer_email": row["customer_email"],
        "company": row["company"],
        "po_number": row["po_number"],
        "requested_delivery": row["requested_delivery"],
        "shipping_address": row["shipping_address"],
        "currency": row["currency"],
        "line_items": json.loads(row["line_items_json"]),
        "subtotal": row["subtotal"],
        "tax": row["tax"],
        "total": row["total"],
        "confidence": row["confidence"],
        "warnings": json.loads(row["warnings_json"]),
        "status": row["status"],
        "decision_card_id": row["decision_card_id"],
        "export_path": row["export_path"],
        "receipt_path": row["receipt_path"],
        "receipt_sha256": row["receipt_sha256"],
    }


def smb_order_extract(
    raw_text: str,
    source_channel: str = "email",
    source_ref: str = "",
    currency: str = "USD",
) -> Dict[str, Any]:
    """Extract a structured order or quote from email, PDF, or form text and raise
    an awdesk Decision Card locally. Zero bytes leave the machine."""
    text = (raw_text or "").strip()
    if not text:
        return {"ok": False, "error": "raw_text is required to extract an order"}

    now = time.time()
    email_match = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)
    customer_email = _extract_field(text, ["Email", "From Email", "Contact Email"]) or (
        email_match.group(0) if email_match else ""
    )
    customer_name = _extract_field(text, ["Customer", "Contact", "Name", "From", "Buyer"])
    if "<" in customer_name:
        customer_name = customer_name.split("<", 1)[0].strip()
    company = _extract_field(text, ["Company", "Organization", "Account", "Business"])
    po_number = _extract_field(text, ["PO", "PO Number", "Purchase Order", "Quote Ref", "Reference"])
    requested_delivery = _extract_field(text, ["Delivery", "Delivery Date", "Needed By", "Ship Date"])
    shipping_address = _extract_field(text, ["Ship To", "Shipping Address", "Address"])

    line_items = _extract_line_items(text)
    subtotal = round(sum(item["line_total"] for item in line_items), 2)
    tax_raw = _extract_field(text, ["Tax", "Sales Tax", "VAT", "GST"])
    tax = _parse_money(tax_raw) or 0.0
    declared_total_raw = _extract_field(text, ["Total", "Grand Total", "Order Total"])
    declared_total = _parse_money(declared_total_raw)
    total = round(subtotal + tax, 2) if line_items else (declared_total or 0.0)

    warnings: List[str] = []
    if not customer_name and not company:
        warnings.append("Missing customer or company name")
    if not customer_email:
        warnings.append("Missing customer email address")
    if not line_items:
        warnings.append("No structured line items parsed; manual review required")
    if declared_total is not None and line_items and abs(declared_total - (subtotal + tax)) > 0.02:
        warnings.append(
            f"Declared total ({declared_total:.2f}) differs from line items + tax ({subtotal + tax:.2f})"
        )

    confidence = max(0.35, round(1.0 - 0.15 * len(warnings), 2))
    fingerprint = hashlib.sha256(f"{now}:{source_ref}:{text[:200]}".encode("utf-8")).hexdigest()[:8]
    order_id = f"ord_{fingerprint}"
    card_id = _card_id_for(f"{PACK_ID}:{order_id}")

    order: Dict[str, Any] = {
        "order_id": order_id,
        "created_at": now,
        "updated_at": now,
        "source_channel": (source_channel or "email").strip().lower(),
        "source_ref": (source_ref or "").strip(),
        "customer_name": customer_name,
        "customer_email": customer_email,
        "company": company,
        "po_number": po_number,
        "requested_delivery": requested_delivery,
        "shipping_address": shipping_address,
        "currency": (currency or "USD").strip().upper(),
        "line_items": line_items,
        "subtotal": subtotal,
        "tax": tax,
        "total": total,
        "confidence": confidence,
        "warnings": warnings,
        "status": "pending_review",
        "decision_card_id": card_id,
        "export_path": "",
        "receipt_path": "",
        "receipt_sha256": "",
    }
    card = _build_decision_card(order)
    anb_text, sha256 = _render_anb_receipt(order, card)
    receipt_path = _state_dir() / "receipts" / f"{order_id}.anb"
    _atomic_write_text(receipt_path, anb_text)
    order["receipt_path"] = str(receipt_path)
    order["receipt_sha256"] = sha256

    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO orders (
                order_id, created_at, updated_at, source_channel, source_ref,
                customer_name, customer_email, company, po_number, requested_delivery,
                shipping_address, currency, line_items_json, subtotal, tax, total,
                confidence, warnings_json, status, decision_card_id, export_path,
                receipt_path, receipt_sha256, raw_text
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                order_id, now, now, order["source_channel"], order["source_ref"],
                customer_name, customer_email, company, po_number, requested_delivery,
                shipping_address, order["currency"], json.dumps(line_items), subtotal,
                tax, total, confidence, json.dumps(warnings), order["status"], card_id,
                "", str(receipt_path), sha256, text,
            ),
        )
        conn.execute(
            """
            INSERT INTO decision_cards (
                card_id, order_id, status, urgency, created_at, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (card_id, order_id, "open", card["urgency"], now, json.dumps(card)),
        )

    return {
        "ok": True,
        "order": order,
        "decision_card": card,
        "receipt_path": str(receipt_path),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_order_list(status: str = "", limit: int = 50) -> Dict[str, Any]:
    """List locally stored inbound orders, optionally filtered by status
    (pending_review | approved | held | rejected | exported)."""
    lim = max(1, min(int(limit or 50), 500))
    st = (status or "").strip().lower()
    with _connect() as conn:
        if st:
            rows = conn.execute(
                "SELECT * FROM orders WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                (st, lim),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM orders ORDER BY created_at DESC LIMIT ?",
                (lim,),
            ).fetchall()
    orders = [_row_to_order(r) for r in rows]
    return {
        "ok": True,
        "count": len(orders),
        "total_value": round(sum(o["total"] for o in orders), 2),
        "orders": orders,
        "cloud_egress_bytes": 0,
    }


def smb_order_get(order_id: str) -> Dict[str, Any]:
    """Return one order by order_id along with its awdesk Decision Card."""
    oid = (order_id or "").strip()
    if not oid:
        return {"ok": False, "error": "order_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM orders WHERE order_id = ?", (oid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"order {oid!r} not found"}
        card_row = conn.execute(
            "SELECT payload_json FROM decision_cards WHERE order_id = ?", (oid,)
        ).fetchone()
    return {
        "ok": True,
        "order": _row_to_order(row),
        "decision_card": json.loads(card_row["payload_json"]) if card_row else None,
        "cloud_egress_bytes": 0,
    }


def smb_order_decide(
    order_id: str,
    decision: str,
    operator: str = "owner",
    note: str = "",
) -> Dict[str, Any]:
    """Apply an operator decision (approve | hold | reject) to an order's awdesk
    Decision Card and seal a replayable .anb receipt locally."""
    oid = (order_id or "").strip()
    dec = (decision or "").strip().lower()
    if dec not in _VALID_DECISIONS:
        return {"ok": False, "error": f"decision must be one of {sorted(_VALID_DECISIONS)}"}

    now = time.time()
    status_map = {"approve": "approved", "hold": "held", "reject": "rejected"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM orders WHERE order_id = ?", (oid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"order {oid!r} not found"}
        card_row = conn.execute(
            "SELECT * FROM decision_cards WHERE order_id = ?", (oid,)
        ).fetchone()
        if not card_row:
            return {"ok": False, "error": f"decision card for {oid!r} not found"}
        if card_row["status"] == "answered" and row["status"] in ("approved", "rejected", "exported"):
            return {
                "ok": False,
                "error": f"decision card {card_row['card_id']} is already closed ({card_row['answer']})",
            }

        card = json.loads(card_row["payload_json"])
        card["status"] = "answered" if dec in ("approve", "reject") else "open"
        card["answer"] = dec
        card["answer_note"] = (note or "").strip() or None
        card["answered_at"] = now
        card["answered_via"] = "awdesk"
        card["answered_by"] = (operator or "owner").strip()

        order = _row_to_order(row)
        order["status"] = status_map[dec]
        order["updated_at"] = now

        anb_text, sha256 = _render_anb_receipt(order, card)
        receipt_path = _state_dir() / "receipts" / f"{oid}.anb"
        _atomic_write_text(receipt_path, anb_text)
        order["receipt_path"] = str(receipt_path)
        order["receipt_sha256"] = sha256

        conn.execute(
            """
            UPDATE orders
            SET status = ?, updated_at = ?, receipt_path = ?, receipt_sha256 = ?
            WHERE order_id = ?
            """,
            (order["status"], now, str(receipt_path), sha256, oid),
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
        "order": order,
        "decision_card": card,
        "receipt_path": str(receipt_path),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_order_export(
    order_id: str = "",
    fmt: str = "csv",
    output_path: str = "",
) -> Dict[str, Any]:
    """Export approved order(s) to local CSV or ERP JSON. Fails closed if the
    requested order has not been approved on its awdesk Decision Card."""
    export_fmt = (fmt or "csv").strip().lower()
    if export_fmt not in ("csv", "json"):
        return {"ok": False, "error": "fmt must be 'csv' or 'json'"}

    oid = (order_id or "").strip()
    with _connect() as conn:
        if oid:
            row = conn.execute("SELECT * FROM orders WHERE order_id = ?", (oid,)).fetchone()
            if not row:
                return {"ok": False, "error": f"order {oid!r} not found"}
            if row["status"] not in ("approved", "exported"):
                return {
                    "ok": False,
                    "error": (
                        f"Refused: order {oid} is {row['status']!r}, not approved. "
                        f"Approve Decision Card {row['decision_card_id']} first."
                    ),
                    "decision_card_id": row["decision_card_id"],
                }
            rows = [row]
        else:
            rows = conn.execute(
                "SELECT * FROM orders WHERE status = 'approved' ORDER BY created_at ASC"
            ).fetchall()
            if not rows:
                return {"ok": False, "error": "No approved orders ready for export"}

        orders = [_row_to_order(r) for r in rows]
        stamp = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = (
            Path(output_path).expanduser()
            if output_path.strip()
            else _state_dir() / "exports" / f"orders_{oid or stamp}.{export_fmt}"
        )

        if export_fmt == "json":
            payload = {
                "exported_at": _now_iso(),
                "pack_id": PACK_ID,
                "cloud_egress_bytes": 0,
                "orders": orders,
            }
            content = json.dumps(payload, indent=2)
            _atomic_write_text(dest, content)
        else:
            import io

            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                [
                    "order_id", "po_number", "company", "customer_name",
                    "customer_email", "requested_delivery", "sku",
                    "description", "quantity", "unit_price", "line_total",
                    "currency", "order_total", "decision_card_id",
                ]
            )
            for o in orders:
                items = o["line_items"] or [
                    {"sku": "UNSPECIFIED", "description": "Order total", "quantity": 1, "unit_price": o["total"], "line_total": o["total"]}
                ]
                for it in items:
                    writer.writerow(
                        [
                            o["order_id"], o["po_number"], o["company"],
                            o["customer_name"], o["customer_email"],
                            o["requested_delivery"], it.get("sku", ""),
                            it.get("description", ""), it.get("quantity", 1),
                            it.get("unit_price", 0.0), it.get("line_total", 0.0),
                            o["currency"], o["total"], o["decision_card_id"],
                        ]
                    )
            content = buf.getvalue()
            _atomic_write_text(dest, content)

        export_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
        now = time.time()
        for o in orders:
            card_row = conn.execute(
                "SELECT payload_json FROM decision_cards WHERE order_id = ?", (o["order_id"],)
            ).fetchone()
            card = json.loads(card_row["payload_json"])
            o["status"] = "exported"
            o["export_path"] = str(dest)
            o["updated_at"] = now
            anb_text, sha256 = _render_anb_receipt(o, card)
            rpath = _state_dir() / "receipts" / f"{o['order_id']}.anb"
            _atomic_write_text(rpath, anb_text)
            conn.execute(
                """
                UPDATE orders
                SET status = 'exported', updated_at = ?, export_path = ?,
                    receipt_path = ?, receipt_sha256 = ?
                WHERE order_id = ?
                """,
                (now, str(dest), str(rpath), sha256, o["order_id"]),
            )

    return {
        "ok": True,
        "exported_count": len(orders),
        "format": export_fmt,
        "export_path": str(dest),
        "export_sha256": export_sha256,
        "order_ids": [o["order_id"] for o in orders],
        "cloud_egress_bytes": 0,
    }


def smb_order_receipt(order_id: str) -> Dict[str, Any]:
    """Read and verify the replayable .anb Agent Notebook receipt for an order."""
    oid = (order_id or "").strip()
    if not oid:
        return {"ok": False, "error": "order_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM orders WHERE order_id = ?", (oid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"order {oid!r} not found"}
    rpath = Path(row["receipt_path"])
    if not rpath.is_file():
        return {"ok": False, "error": f"receipt file missing at {rpath}"}
    content = rpath.read_text(encoding="utf-8")
    verified = row["receipt_sha256"] in content and "kind: AgentNotebook" in content
    return {
        "ok": True,
        "order_id": oid,
        "receipt_path": str(rpath),
        "receipt_sha256": row["receipt_sha256"],
        "verified": verified,
        "anb_content": content,
        "cloud_egress_bytes": 0,
    }


TOOLS = (
    smb_order_extract,
    smb_order_list,
    smb_order_get,
    smb_order_decide,
    smb_order_export,
    smb_order_receipt,
)

_READ_TOOLS = {"smb_order_list", "smb_order_get", "smb_order_receipt"}


def register(registry: Any) -> int:
    """Register all six SMB Order Intake tools on an adk ToolRegistry."""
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
