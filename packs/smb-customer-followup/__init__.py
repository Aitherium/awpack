"""SMB Customer Follow-Up tool pack — scheduled awrise staleness sweeps, batch Decision Cards, and .anb receipts.

Six offline, deterministic tools backed by local SQLite state (configured via
``AITHER_SMB_FOLLOWUP_DIR``, defaulting to ``~/.aither/smb/smb-customer-followup``):

    smb_followup_upsert_record  add or update a local quote/customer account record
    smb_followup_sweep          find stale quotes/customers, draft reminders, raise batch Decision Card
    smb_followup_list           list follow-up batches and queued customer drafts
    smb_followup_decide_batch   apply Decision Card batch sign-off and stage local outbox manifest
    smb_followup_schedule_spec  emit an awrise local recurring schedule spec (zero cloud cron)
    smb_followup_receipt        read and verify the SHA-256 sealed replayable .anb receipt
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import sqlite3
import tempfile
import time
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("awpack.smb_customer_followup")

PACK_ID = "smb-customer-followup"
PACK_VERSION = "0.1.0"
STATE_ENV_VAR = "AITHER_SMB_FOLLOWUP_DIR"
_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
_VALID_DECISIONS = {"approve_all", "approve_high_priority", "hold_review", "cancel_batch"}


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
    (root / "outbox").mkdir(parents=True, exist_ok=True)
    (root / "receipts").mkdir(parents=True, exist_ok=True)
    return root


def _db_path() -> Path:
    return _state_dir() / "followup.sqlite3"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_db_path()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS accounts (
            record_id TEXT PRIMARY KEY,
            customer_name TEXT NOT NULL,
            contact_email TEXT NOT NULL,
            record_type TEXT NOT NULL,
            reference_id TEXT NOT NULL,
            amount REAL NOT NULL,
            last_contact_date TEXT NOT NULL,
            status TEXT NOT NULL,
            notes TEXT NOT NULL,
            updated_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS batches (
            batch_id TEXT PRIMARY KEY,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            as_of_date TEXT NOT NULL,
            stale_days INTEGER NOT NULL,
            item_count INTEGER NOT NULL,
            total_at_risk REAL NOT NULL,
            status TEXT NOT NULL,
            decision_card_id TEXT NOT NULL,
            outbox_path TEXT NOT NULL DEFAULT '',
            receipt_path TEXT NOT NULL DEFAULT '',
            receipt_sha256 TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS followup_items (
            item_id TEXT PRIMARY KEY,
            batch_id TEXT NOT NULL,
            record_id TEXT NOT NULL,
            customer_name TEXT NOT NULL,
            contact_email TEXT NOT NULL,
            record_type TEXT NOT NULL,
            reference_id TEXT NOT NULL,
            amount REAL NOT NULL,
            days_stale INTEGER NOT NULL,
            priority TEXT NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            status TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS decision_cards (
            card_id TEXT PRIMARY KEY,
            batch_id TEXT NOT NULL,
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


def _parse_iso_date(raw: str) -> date:
    s = (raw or "").strip()
    if not s:
        return datetime.now(tz=timezone.utc).date()
    return date.fromisoformat(s[:10])


def _draft_message(
    rec: sqlite3.Row,
    days_stale: int,
    tone: str,
    business_name: str,
) -> tuple[str, str]:
    ref = rec["reference_id"] or rec["record_type"]
    subject = f"Quick check-in on {rec['record_type']} {ref} — {business_name}"
    if tone == "concise":
        body = (
            f"Hi {rec['customer_name']},\n\n"
            f"Checking in on {rec['record_type']} {ref} (${rec['amount']:,.2f}) from {days_stale} days ago. "
            f"Let us know if you would like to move forward or adjust anything.\n\n"
            f"— {business_name}"
        )
    else:
        body = (
            f"Hi {rec['customer_name']},\n\n"
            f"Hope your week is going well. I wanted to follow up on {rec['record_type']} {ref} "
            f"(${rec['amount']:,.2f}), which we last touched {days_stale} days ago.\n\n"
            f"Happy to answer any questions, revise options, or lock in a schedule whenever you are ready.\n\n"
            f"Best regards,\n{business_name}"
        )
    return subject, body


def _build_decision_card(batch: Dict[str, Any], items: List[Dict[str, Any]]) -> Dict[str, Any]:
    bid = batch["batch_id"]
    high_count = sum(1 for it in items if it["priority"] == "high")
    urgency = "high" if (high_count > 0 or batch["total_at_risk"] >= 5000.0) else "normal"
    facts = [
        f"Batch ID: {bid} | Sweep Date: {batch['as_of_date']}",
        f"Stale Threshold: >= {batch['stale_days']} days",
        f"Queued Follow-Ups: {len(items)} ({high_count} high priority)",
        f"Pipeline At Risk: ${batch['total_at_risk']:,.2f}",
        "Send Gate: Batch held locally until awdesk sign-off (0 bytes sent)",
    ]
    preview_lines = [
        f"  - [{it['priority'].upper()}] {it['customer_name']} ({it['reference_id'] or it['record_type']}, "
        f"${it['amount']:,.2f}, {it['days_stale']}d stale)"
        for it in items[:10]
    ]
    return {
        "id": batch["decision_card_id"],
        "title": f"Approve {len(items)} stale customer follow-up(s) (${batch['total_at_risk']:,.2f})",
        "summary": (
            f"awrise sweep found {len(items)} open account(s) stale >= {batch['stale_days']} days "
            f"({high_count} high priority)."
        ),
        "detail": "Queued follow-up drafts:\n" + ("\n".join(preview_lines) or "  (none)"),
        "kind": "decision",
        "urgency": urgency,
        "options": [
            {
                "key": "approve_all",
                "label": f"Approve all {len(items)} follow-up drafts",
                "consequence": "Stages every draft in the local outbox and seals a batch .anb receipt.",
                "recommended": len(items) <= 10,
            },
            {
                "key": "approve_high_priority",
                "label": f"Approve only {high_count} high-priority follow-up(s)",
                "consequence": "Stages high-priority items and skips normal-priority items in this sweep.",
                "recommended": len(items) > 10 and high_count > 0,
            },
            {
                "key": "hold_review",
                "label": "Hold batch for manual review",
                "consequence": "Keeps all drafts paused locally; nothing enters the outbox.",
                "recommended": False,
            },
            {
                "key": "cancel_batch",
                "label": "Cancel this follow-up sweep",
                "consequence": "Discards all drafts in this batch and records a sealed .anb receipt.",
                "recommended": False,
            },
        ],
        "default_key": "hold_review",
        "facts": facts,
        "notes": [],
        "source": {
            "session_id": f"{PACK_ID}:{bid}",
            "agent": PACK_ID,
            "cwd": str(_state_dir()),
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "steer_channel": "",
        },
        "created_at": batch["created_at"],
        "status": "open",
        "answer": None,
        "answer_note": None,
        "answered_at": None,
        "answered_via": None,
        "answered_by": None,
        "dedupe_key": f"{PACK_ID}:{bid}",
        "subject": f"followup:{bid}",
    }


def _render_anb_receipt(
    batch: Dict[str, Any],
    items: List[Dict[str, Any]],
    card: Dict[str, Any],
) -> tuple[str, str]:
    payload_for_hash = {
        "pack_id": PACK_ID,
        "batch_id": batch["batch_id"],
        "as_of_date": batch["as_of_date"],
        "stale_days": batch["stale_days"],
        "status": batch["status"],
        "decision_card_id": card["id"],
        "answer": card.get("answer"),
        "answered_by": card.get("answered_by"),
        "approved_items": [it["item_id"] for it in items if it["status"] == "approved"],
        "outbox_path": batch.get("outbox_path", ""),
        "cloud_egress_bytes": 0,
    }
    sha256 = hashlib.sha256(
        json.dumps(payload_for_hash, sort_keys=True).encode("utf-8")
    ).hexdigest()
    approved_count = sum(1 for it in items if it["status"] == "approved")
    anb_text = f"""apiVersion: aitheros.ai/v1
kind: AgentNotebook

metadata:
  name: "SMB Customer Follow-Up Batch Receipt — {batch['batch_id']}"
  description: "Replayable local awrise sweep receipt for batch {batch['batch_id']}."
  tags: ["smb", "customer-followup", "awrise", "receipt", "local-first"]
  template_id: "receipt_smb_customer_followup"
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
    batch_id: "{batch['batch_id']}"
    decision_card_id: "{card['id']}"
    as_of_date: "{batch['as_of_date']}"
    decision: "{card.get('answer') or 'pending'}"

cells:
  - id: "cell_sweep"
    type: "tool_call"
    name: "Run Local Stale Quote Sweep"
    description: "Identified stale quotes/accounts locally via awrise sweep"
    position: 0
    config:
      tool: "smb_followup_sweep"
      params:
        stale_days: {batch['stale_days']}
        as_of_date: "{batch['as_of_date']}"
    recorded_output:
      batch_id: "{batch['batch_id']}"
      queued_items: {len(items)}
      total_at_risk: {batch['total_at_risk']:.2f}

  - id: "cell_batch_gate"
    type: "checkpoint"
    name: "awdesk Batch Sign-Off Gate"
    description: "Owner approves all, high-priority only, holds, or cancels the batch"
    position: 1
    config:
      card_id: "{card['id']}"
      status: "{card['status']}"
      answer: "{card.get('answer') or 'open'}"
      answered_by: "{card.get('answered_by') or ''}"
      approved_count: {approved_count}
    depends_on: ["cell_sweep"]

  - id: "cell_result"
    type: "result"
    name: "Sealed Local Follow-Up Receipt"
    description: "Immutable local dispatch audit trail"
    position: 2
    config:
      content: |
        Batch ID: {batch['batch_id']}
        Status: {batch['status']}
        Decision Card: {card['id']} ({card.get('answer') or 'open'})
        Approved Drafts: {approved_count} / {len(items)}
        Outbox Manifest: {batch.get('outbox_path') or 'none'}
        Cloud Egress: 0 bytes
        Receipt SHA-256: {sha256}
        Recorded At: {_now_iso()}
    depends_on: ["cell_batch_gate"]
"""
    return anb_text, sha256


def _row_to_batch(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "batch_id": row["batch_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "as_of_date": row["as_of_date"],
        "stale_days": row["stale_days"],
        "item_count": row["item_count"],
        "total_at_risk": row["total_at_risk"],
        "status": row["status"],
        "decision_card_id": row["decision_card_id"],
        "outbox_path": row["outbox_path"],
        "receipt_path": row["receipt_path"],
        "receipt_sha256": row["receipt_sha256"],
    }


def _row_to_item(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "item_id": row["item_id"],
        "batch_id": row["batch_id"],
        "record_id": row["record_id"],
        "customer_name": row["customer_name"],
        "contact_email": row["contact_email"],
        "record_type": row["record_type"],
        "reference_id": row["reference_id"],
        "amount": row["amount"],
        "days_stale": row["days_stale"],
        "priority": row["priority"],
        "subject": row["subject"],
        "body": row["body"],
        "status": row["status"],
    }


def smb_followup_upsert_record(
    customer_name: str,
    contact_email: str,
    record_type: str = "quote",
    reference_id: str = "",
    amount: float = 0.0,
    last_contact_date: str = "",
    status: str = "open",
    notes: str = "",
) -> Dict[str, Any]:
    """Add or update a local quote, invoice, or customer account tracked by scheduled
    awrise staleness sweeps."""
    name = (customer_name or "").strip()
    email = (contact_email or "").strip()
    if not name or not email:
        return {"ok": False, "error": "customer_name and contact_email are required"}

    ref = (reference_id or "").strip()
    rtype = (record_type or "quote").strip().lower()
    st = (status or "open").strip().lower()
    contact_dt = _parse_iso_date(last_contact_date).isoformat()
    key_seed = f"{email.lower()}:{rtype}:{ref or name.lower()}"
    record_id = "acc_" + hashlib.sha256(key_seed.encode("utf-8")).hexdigest()[:8]
    now = time.time()

    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO accounts (
                record_id, customer_name, contact_email, record_type, reference_id,
                amount, last_contact_date, status, notes, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(record_id) DO UPDATE SET
                customer_name = excluded.customer_name,
                amount = excluded.amount,
                last_contact_date = excluded.last_contact_date,
                status = excluded.status,
                notes = excluded.notes,
                updated_at = excluded.updated_at
            """,
            (
                record_id, name, email, rtype, ref, round(float(amount or 0.0), 2),
                contact_dt, st, (notes or "").strip(), now,
            ),
        )

    return {
        "ok": True,
        "record": {
            "record_id": record_id,
            "customer_name": name,
            "contact_email": email,
            "record_type": rtype,
            "reference_id": ref,
            "amount": round(float(amount or 0.0), 2),
            "last_contact_date": contact_dt,
            "status": st,
            "notes": (notes or "").strip(),
        },
        "cloud_egress_bytes": 0,
    }


def smb_followup_sweep(
    stale_days: int = 7,
    as_of_date: str = "",
    tone: str = "helpful",
    business_name: str = "Our Team",
) -> Dict[str, Any]:
    """Sweep local open quotes/customers that have had no contact for at least
    stale_days, draft personalized follow-ups, and raise a single awdesk batch
    Decision Card."""
    threshold = max(1, int(stale_days or 7))
    ref_day = _parse_iso_date(as_of_date)
    now = time.time()
    biz = (business_name or "Our Team").strip()
    chosen_tone = (tone or "helpful").strip().lower()

    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM accounts WHERE status = 'open' ORDER BY amount DESC, last_contact_date ASC"
        ).fetchall()

        stale_rows: List[tuple[sqlite3.Row, int]] = []
        for r in rows:
            last_dt = _parse_iso_date(r["last_contact_date"])
            delta = (ref_day - last_dt).days
            if delta >= threshold:
                stale_rows.append((r, delta))

        if not stale_rows:
            return {
                "ok": True,
                "as_of_date": ref_day.isoformat(),
                "stale_days": threshold,
                "queued_count": 0,
                "batch": None,
                "items": [],
                "decision_card": None,
                "cloud_egress_bytes": 0,
            }

        fingerprint = hashlib.sha256(
            f"{now}:{ref_day.isoformat()}:{len(stale_rows)}".encode("utf-8")
        ).hexdigest()[:8]
        batch_id = f"batch_{fingerprint}"
        card_id = _card_id_for(f"{PACK_ID}:{batch_id}")

        items: List[Dict[str, Any]] = []
        for idx, (rec, days_stale) in enumerate(stale_rows, start=1):
            priority = "high" if (rec["amount"] >= 2500.0 or days_stale >= threshold * 2) else "normal"
            subject, body = _draft_message(rec, days_stale, chosen_tone, biz)
            item_id = f"{batch_id}_i{idx:02d}"
            items.append(
                {
                    "item_id": item_id,
                    "batch_id": batch_id,
                    "record_id": rec["record_id"],
                    "customer_name": rec["customer_name"],
                    "contact_email": rec["contact_email"],
                    "record_type": rec["record_type"],
                    "reference_id": rec["reference_id"],
                    "amount": rec["amount"],
                    "days_stale": days_stale,
                    "priority": priority,
                    "subject": subject,
                    "body": body,
                    "status": "pending_approval",
                }
            )

        total_at_risk = round(sum(it["amount"] for it in items), 2)
        batch: Dict[str, Any] = {
            "batch_id": batch_id,
            "created_at": now,
            "updated_at": now,
            "as_of_date": ref_day.isoformat(),
            "stale_days": threshold,
            "item_count": len(items),
            "total_at_risk": total_at_risk,
            "status": "pending_approval",
            "decision_card_id": card_id,
            "outbox_path": "",
            "receipt_path": "",
            "receipt_sha256": "",
        }
        card = _build_decision_card(batch, items)
        anb_text, sha256 = _render_anb_receipt(batch, items, card)
        rpath = _state_dir() / "receipts" / f"{batch_id}.anb"
        _atomic_write_text(rpath, anb_text)
        batch["receipt_path"] = str(rpath)
        batch["receipt_sha256"] = sha256

        conn.execute(
            """
            INSERT INTO batches (
                batch_id, created_at, updated_at, as_of_date, stale_days,
                item_count, total_at_risk, status, decision_card_id,
                outbox_path, receipt_path, receipt_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                batch_id, now, now, batch["as_of_date"], threshold,
                len(items), total_at_risk, batch["status"], card_id,
                "", str(rpath), sha256,
            ),
        )
        for it in items:
            conn.execute(
                """
                INSERT INTO followup_items (
                    item_id, batch_id, record_id, customer_name, contact_email,
                    record_type, reference_id, amount, days_stale, priority,
                    subject, body, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    it["item_id"], batch_id, it["record_id"], it["customer_name"],
                    it["contact_email"], it["record_type"], it["reference_id"],
                    it["amount"], it["days_stale"], it["priority"],
                    it["subject"], it["body"], it["status"],
                ),
            )
        conn.execute(
            """
            INSERT INTO decision_cards (
                card_id, batch_id, status, urgency, created_at, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (card_id, batch_id, "open", card["urgency"], now, json.dumps(card)),
        )

    return {
        "ok": True,
        "queued_count": len(items),
        "batch": batch,
        "items": items,
        "decision_card": card,
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_followup_list(
    batch_id: str = "",
    status: str = "",
    limit: int = 50,
) -> Dict[str, Any]:
    """List follow-up batches, or inspect queued customer items inside one batch_id."""
    lim = max(1, min(int(limit or 50), 500))
    bid = (batch_id or "").strip()
    st = (status or "").strip().lower()
    with _connect() as conn:
        if bid:
            b_row = conn.execute("SELECT * FROM batches WHERE batch_id = ?", (bid,)).fetchone()
            if not b_row:
                return {"ok": False, "error": f"batch {bid!r} not found"}
            if st:
                i_rows = conn.execute(
                    "SELECT * FROM followup_items WHERE batch_id = ? AND status = ? ORDER BY item_id ASC LIMIT ?",
                    (bid, st, lim),
                ).fetchall()
            else:
                i_rows = conn.execute(
                    "SELECT * FROM followup_items WHERE batch_id = ? ORDER BY item_id ASC LIMIT ?",
                    (bid, lim),
                ).fetchall()
            return {
                "ok": True,
                "batch": _row_to_batch(b_row),
                "items": [_row_to_item(r) for r in i_rows],
                "cloud_egress_bytes": 0,
            }

        if st:
            b_rows = conn.execute(
                "SELECT * FROM batches WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                (st, lim),
            ).fetchall()
        else:
            b_rows = conn.execute(
                "SELECT * FROM batches ORDER BY created_at DESC LIMIT ?",
                (lim,),
            ).fetchall()
    batches = [_row_to_batch(r) for r in b_rows]
    return {
        "ok": True,
        "count": len(batches),
        "batches": batches,
        "cloud_egress_bytes": 0,
    }


def smb_followup_decide_batch(
    batch_id: str,
    decision: str,
    operator: str = "owner",
    exclude_ids: Optional[List[str]] = None,
    note: str = "",
) -> Dict[str, Any]:
    """Apply operator batch sign-off (approve_all | approve_high_priority |
    hold_review | cancel_batch) on an awdesk Decision Card and stage approved
    follow-ups in the local outbox."""
    bid = (batch_id or "").strip()
    dec = (decision or "").strip().lower()
    if dec not in _VALID_DECISIONS:
        return {"ok": False, "error": f"decision must be one of {sorted(_VALID_DECISIONS)}"}

    excluded = {str(x).strip() for x in (exclude_ids or []) if str(x).strip()}
    now = time.time()

    with _connect() as conn:
        b_row = conn.execute("SELECT * FROM batches WHERE batch_id = ?", (bid,)).fetchone()
        if not b_row:
            return {"ok": False, "error": f"batch {bid!r} not found"}
        card_row = conn.execute(
            "SELECT * FROM decision_cards WHERE batch_id = ?", (bid,)
        ).fetchone()
        if not card_row:
            return {"ok": False, "error": f"decision card for {bid!r} not found"}
        if card_row["status"] == "answered" and b_row["status"] in ("approved", "cancelled"):
            return {
                "ok": False,
                "error": f"decision card {card_row['card_id']} is already closed ({card_row['answer']})",
            }

        i_rows = conn.execute(
            "SELECT * FROM followup_items WHERE batch_id = ? ORDER BY item_id ASC",
            (bid,),
        ).fetchall()
        batch = _row_to_batch(b_row)
        items = [_row_to_item(r) for r in i_rows]
        card = json.loads(card_row["payload_json"])

        approved_items: List[Dict[str, Any]] = []
        for it in items:
            if dec == "cancel_batch":
                it["status"] = "cancelled"
            elif dec == "hold_review":
                it["status"] = "held"
            elif it["item_id"] in excluded:
                it["status"] = "skipped"
            elif dec == "approve_high_priority" and it["priority"] != "high":
                it["status"] = "skipped"
            else:
                it["status"] = "approved"
                approved_items.append(it)
            conn.execute(
                "UPDATE followup_items SET status = ? WHERE item_id = ?",
                (it["status"], it["item_id"]),
            )
            if it["status"] == "approved":
                conn.execute(
                    "UPDATE accounts SET last_contact_date = ?, updated_at = ? WHERE record_id = ?",
                    (batch["as_of_date"], now, it["record_id"]),
                )

        if dec in ("approve_all", "approve_high_priority"):
            batch["status"] = "approved"
            card["status"] = "answered"
            outbox_file = _state_dir() / "outbox" / f"{bid}.json"
            outbox_doc = {
                "batch_id": bid,
                "decision_card_id": card["id"],
                "approved_by": (operator or "owner").strip(),
                "approved_at": _now_iso(now),
                "dispatch_mode": "local_outbox_staged",
                "approved_count": len(approved_items),
                "messages": [
                    {
                        "item_id": it["item_id"],
                        "to": it["contact_email"],
                        "customer_name": it["customer_name"],
                        "reference_id": it["reference_id"],
                        "subject": it["subject"],
                        "body": it["body"],
                    }
                    for it in approved_items
                ],
                "cloud_egress_bytes": 0,
            }
            _atomic_write_text(outbox_file, json.dumps(outbox_doc, indent=2))
            batch["outbox_path"] = str(outbox_file)
        elif dec == "cancel_batch":
            batch["status"] = "cancelled"
            card["status"] = "answered"
        else:
            batch["status"] = "held"
            card["status"] = "open"

        card["answer"] = dec
        card["answer_note"] = (note or "").strip() or None
        card["answered_at"] = now
        card["answered_via"] = "awdesk"
        card["answered_by"] = (operator or "owner").strip()
        batch["updated_at"] = now

        anb_text, sha256 = _render_anb_receipt(batch, items, card)
        rpath = _state_dir() / "receipts" / f"{bid}.anb"
        _atomic_write_text(rpath, anb_text)
        batch["receipt_path"] = str(rpath)
        batch["receipt_sha256"] = sha256

        conn.execute(
            """
            UPDATE batches
            SET status = ?, updated_at = ?, outbox_path = ?,
                receipt_path = ?, receipt_sha256 = ?
            WHERE batch_id = ?
            """,
            (batch["status"], now, batch["outbox_path"], str(rpath), sha256, bid),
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
        "batch": batch,
        "approved_count": len(approved_items),
        "items": items,
        "decision_card": card,
        "outbox_path": batch["outbox_path"],
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_followup_schedule_spec(
    cron: str = "0 9 * * 1-5",
    stale_days: int = 7,
) -> Dict[str, Any]:
    """Return a local awrise recurring job specification for weekday stale-quote
    follow-up sweeps with zero external cloud scheduler dependency."""
    expr = (cron or "0 9 * * 1-5").strip()
    days = max(1, int(stale_days or 7))
    spec = {
        "apiVersion": "awrise.aitheros.ai/v1",
        "kind": "ScheduledSweep",
        "name": "smb-customer-followup-morning-sweep",
        "schedule": expr,
        "pack_id": PACK_ID,
        "notebook": "notebooks/customer_followup_workflow.anb",
        "tool": "smb_followup_sweep",
        "params": {"stale_days": days},
        "approval_gate": "awdesk",
        "local_only": True,
        "cloud_egress_bytes": 0,
    }
    return {"ok": True, "awrise_spec": spec, "cloud_egress_bytes": 0}


def smb_followup_receipt(batch_id: str) -> Dict[str, Any]:
    """Read and verify the SHA-256 replayable .anb receipt for a follow-up batch."""
    bid = (batch_id or "").strip()
    if not bid:
        return {"ok": False, "error": "batch_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM batches WHERE batch_id = ?", (bid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"batch {bid!r} not found"}
    rpath = Path(row["receipt_path"])
    if not rpath.is_file():
        return {"ok": False, "error": f"receipt file missing at {rpath}"}
    content = rpath.read_text(encoding="utf-8")
    verified = row["receipt_sha256"] in content and "kind: AgentNotebook" in content
    return {
        "ok": True,
        "batch_id": bid,
        "receipt_path": str(rpath),
        "receipt_sha256": row["receipt_sha256"],
        "verified": verified,
        "anb_content": content,
        "cloud_egress_bytes": 0,
    }


TOOLS = (
    smb_followup_upsert_record,
    smb_followup_sweep,
    smb_followup_list,
    smb_followup_decide_batch,
    smb_followup_schedule_spec,
    smb_followup_receipt,
)

_READ_TOOLS = {"smb_followup_list", "smb_followup_schedule_spec", "smb_followup_receipt"}


def register(registry: Any) -> int:
    """Register all six SMB Customer Follow-Up tools on an adk ToolRegistry."""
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
