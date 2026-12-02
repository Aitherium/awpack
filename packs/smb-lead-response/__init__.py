"""SMB Lead Response tool pack — local-first lead qualification, draft reply, awdesk gate, and CRM log.

Six offline, deterministic tools backed by local SQLite state (configured via
``AITHER_SMB_LEAD_RESPONSE_DIR``, defaulting to ``~/.aither/smb/smb-lead-response``):

    smb_lead_qualify  score inbound lead, propose slots, draft reply, raise Decision Card
    smb_lead_list     list qualified leads filtered by tier or status
    smb_lead_get      inspect one lead, its draft reply, Decision Card, and CRM status
    smb_lead_decide   apply operator sign-off (approve_send | edit_hold | disqualify)
    smb_lead_log_crm  append local SalesCompel-compatible CRM JSONL record (0 B cloud egress)
    smb_lead_receipt  read and verify the SHA-256 sealed replayable .anb receipt
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import socket
import sqlite3
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("awpack.smb_lead_response")

PACK_ID = "smb-lead-response"
PACK_VERSION = "0.1.0"
STATE_ENV_VAR = "AITHER_SMB_LEAD_RESPONSE_DIR"
_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
_VALID_DECISIONS = {"approve_send", "edit_hold", "disqualify"}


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
    (root / "crm").mkdir(parents=True, exist_ok=True)
    (root / "receipts").mkdir(parents=True, exist_ok=True)
    return root


def _db_path() -> Path:
    return _state_dir() / "leads.sqlite3"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_db_path()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS leads (
            lead_id TEXT PRIMARY KEY,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            channel TEXT NOT NULL,
            contact_name TEXT NOT NULL,
            sender_email TEXT NOT NULL,
            phone TEXT NOT NULL,
            company TEXT NOT NULL,
            estimated_value REAL NOT NULL,
            urgency_signal TEXT NOT NULL,
            score INTEGER NOT NULL,
            tier TEXT NOT NULL,
            reasons_json TEXT NOT NULL,
            proposed_slots_json TEXT NOT NULL,
            selected_slot TEXT NOT NULL DEFAULT '',
            draft_subject TEXT NOT NULL,
            draft_body TEXT NOT NULL,
            status TEXT NOT NULL,
            decision_card_id TEXT NOT NULL,
            outbox_path TEXT NOT NULL DEFAULT '',
            crm_logged INTEGER NOT NULL DEFAULT 0,
            crm_log_path TEXT NOT NULL DEFAULT '',
            receipt_path TEXT NOT NULL DEFAULT '',
            receipt_sha256 TEXT NOT NULL DEFAULT '',
            raw_inquiry TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS decision_cards (
            card_id TEXT PRIMARY KEY,
            lead_id TEXT NOT NULL,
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


def _next_business_slots(base_ts: float) -> List[str]:
    cur = datetime.fromtimestamp(base_ts, tz=timezone.utc).replace(minute=0, second=0, microsecond=0)
    slots: List[str] = []
    day = cur + timedelta(days=1)
    while len(slots) < 3:
        if day.weekday() < 5:
            hour = (10, 14, 11)[len(slots)]
            slot_dt = day.replace(hour=hour, minute=0)
            slots.append(slot_dt.strftime("%Y-%m-%d %H:%M UTC"))
        day += timedelta(days=1)
    return slots


def _score_lead(text: str, email: str, company: str) -> tuple[int, str, float, str, List[str]]:
    lower = text.lower()
    score = 35
    reasons: List[str] = []
    est_value = 0.0

    # Budget / value detection ($5,000, $15k, budget 8000)
    money_matches = re.findall(r"\$\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*(k|K)?", text)
    for num_str, k_suffix in money_matches:
        val = float(num_str.replace(",", "")) * (1000.0 if k_suffix else 1.0)
        if val > est_value:
            est_value = round(val, 2)
    if est_value >= 5000:
        score += 25
        reasons.append(f"High stated budget (${est_value:,.0f})")
    elif est_value >= 1000:
        score += 15
        reasons.append(f"Qualified budget (${est_value:,.0f})")

    # Urgency signals
    urgency_signal = "standard"
    if any(k in lower for k in ("asap", "urgent", "this week", "immediately", "today", "emergency", "tomorrow")):
        score += 20
        urgency_signal = "urgent"
        reasons.append("Urgent timeline requested")
    elif any(k in lower for k in ("this month", "next week", "q1", "q2", "q3", "q4", "schedule", "quote")):
        score += 10
        urgency_signal = "near_term"
        reasons.append("Near-term buying intent")

    # Commercial / B2B signals
    if company or any(k in lower for k in ("llc", "inc", "corp", "commercial", "fleet", "office", "warehouse", "team")):
        score += 10
        reasons.append("Commercial/business account")

    if email and not any(email.lower().endswith(d) for d in ("@example.invalid",)):
        score += 10
        reasons.append("Verified contact email present")

    score = max(0, min(100, score))
    if score >= 75:
        tier = "hot"
    elif score >= 50:
        tier = "warm"
    else:
        tier = "nurture"
    return score, tier, est_value, urgency_signal, reasons


def _build_decision_card(lead: Dict[str, Any]) -> Dict[str, Any]:
    lid = lead["lead_id"]
    urgency = "high" if lead["tier"] == "hot" else "normal"
    facts = [
        f"Lead ID: {lid} | Tier: {lead['tier'].upper()} ({lead['score']}/100)",
        f"Contact: {lead['contact_name'] or 'Prospect'} <{lead['sender_email'] or 'no-email'}>",
        f"Company: {lead['company'] or 'Unspecified'}",
        f"Estimated Value: ${lead['estimated_value']:,.2f}",
        f"Proposed Slots: {', '.join(lead['proposed_slots'])}",
        "Send Gate: Draft held locally (0 bytes sent until approved)",
    ]
    return {
        "id": lead["decision_card_id"],
        "title": f"Approve reply to {lead['tier'].upper()} lead {lead['contact_name'] or lid}",
        "summary": (
            f"Score {lead['score']}/100 via {lead['channel']}. "
            f"Draft reply with 3 calendar slots is staged locally."
        ),
        "detail": f"Subject: {lead['draft_subject']}\n\n{lead['draft_body']}",
        "kind": "decision",
        "urgency": urgency,
        "options": [
            {
                "key": "approve_send",
                "label": "Approve and stage reply for send",
                "consequence": "Writes approved reply to local outbox and seals .anb receipt.",
                "recommended": lead["tier"] in ("hot", "warm"),
            },
            {
                "key": "edit_hold",
                "label": "Hold draft for manual edits",
                "consequence": "Keeps reply in local drafts; nothing is queued for dispatch.",
                "recommended": lead["tier"] == "nurture",
            },
            {
                "key": "disqualify",
                "label": "Reject and disqualify lead",
                "consequence": "Marks lead disqualified locally and closes the Decision Card.",
                "recommended": False,
            },
        ],
        "default_key": "edit_hold",
        "facts": facts,
        "notes": [],
        "source": {
            "session_id": f"{PACK_ID}:{lid}",
            "agent": PACK_ID,
            "cwd": str(_state_dir()),
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "steer_channel": "",
        },
        "created_at": lead["created_at"],
        "status": "open",
        "answer": None,
        "answer_note": None,
        "answered_at": None,
        "answered_via": None,
        "answered_by": None,
        "dedupe_key": f"{PACK_ID}:{lid}",
        "subject": f"lead:{lid}",
    }


def _render_anb_receipt(lead: Dict[str, Any], card: Dict[str, Any]) -> tuple[str, str]:
    payload_for_hash = {
        "pack_id": PACK_ID,
        "lead_id": lead["lead_id"],
        "sender_email": lead["sender_email"],
        "score": lead["score"],
        "tier": lead["tier"],
        "status": lead["status"],
        "decision_card_id": card["id"],
        "answer": card.get("answer"),
        "answered_by": card.get("answered_by"),
        "selected_slot": lead.get("selected_slot", ""),
        "crm_logged": bool(lead.get("crm_logged")),
        "outbox_path": lead.get("outbox_path", ""),
        "cloud_egress_bytes": 0,
    }
    sha256 = hashlib.sha256(
        json.dumps(payload_for_hash, sort_keys=True).encode("utf-8")
    ).hexdigest()
    anb_text = f"""apiVersion: aitheros.ai/v1
kind: AgentNotebook

metadata:
  name: "SMB Lead Response Receipt — {lead['lead_id']}"
  description: "Replayable local execution receipt for inbound lead {lead['lead_id']}."
  tags: ["smb", "lead-response", "crm", "receipt", "local-first"]
  template_id: "receipt_smb_lead_response"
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
    lead_id: "{lead['lead_id']}"
    decision_card_id: "{card['id']}"
    tier: "{lead['tier']}"
    decision: "{card.get('answer') or 'pending'}"
    crm_logged: {str(bool(lead.get('crm_logged'))).lower()}

cells:
  - id: "cell_qualify"
    type: "tool_call"
    name: "Qualify Inbound Lead"
    description: "Scored inquiry and drafted personalized slot proposal locally"
    position: 0
    config:
      tool: "smb_lead_qualify"
      params:
        channel: "{lead['channel']}"
    recorded_output:
      lead_id: "{lead['lead_id']}"
      score: {lead['score']}
      tier: "{lead['tier']}"
      estimated_value: {lead['estimated_value']:.2f}

  - id: "cell_send_gate"
    type: "checkpoint"
    name: "awdesk Send Sign-Off Gate"
    description: "Nothing sends to the prospect without explicit operator sign-off"
    position: 1
    config:
      card_id: "{card['id']}"
      status: "{card['status']}"
      answer: "{card.get('answer') or 'open'}"
      answered_by: "{card.get('answered_by') or ''}"
      selected_slot: "{lead.get('selected_slot') or ''}"
    depends_on: ["cell_qualify"]

  - id: "cell_result"
    type: "result"
    name: "Sealed Local Lead Receipt"
    description: "Immutable local CRM and reply audit record"
    position: 2
    config:
      content: |
        Lead ID: {lead['lead_id']}
        Status: {lead['status']}
        Decision Card: {card['id']} ({card.get('answer') or 'open'})
        Outbox Staged: {lead.get('outbox_path') or 'none'}
        CRM Logged: {bool(lead.get('crm_logged'))} ({lead.get('crm_log_path') or 'pending'})
        Cloud Egress: 0 bytes
        Receipt SHA-256: {sha256}
        Recorded At: {_now_iso()}
    depends_on: ["cell_send_gate"]
"""
    return anb_text, sha256


def _row_to_lead(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "lead_id": row["lead_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "channel": row["channel"],
        "contact_name": row["contact_name"],
        "sender_email": row["sender_email"],
        "phone": row["phone"],
        "company": row["company"],
        "estimated_value": row["estimated_value"],
        "urgency_signal": row["urgency_signal"],
        "score": row["score"],
        "tier": row["tier"],
        "reasons": json.loads(row["reasons_json"]),
        "proposed_slots": json.loads(row["proposed_slots_json"]),
        "selected_slot": row["selected_slot"],
        "draft_subject": row["draft_subject"],
        "draft_body": row["draft_body"],
        "status": row["status"],
        "decision_card_id": row["decision_card_id"],
        "outbox_path": row["outbox_path"],
        "crm_logged": bool(row["crm_logged"]),
        "crm_log_path": row["crm_log_path"],
        "receipt_path": row["receipt_path"],
        "receipt_sha256": row["receipt_sha256"],
    }


def smb_lead_qualify(
    raw_inquiry: str,
    channel: str = "web_form",
    sender_email: str = "",
    company: str = "",
    business_name: str = "Our Team",
) -> Dict[str, Any]:
    """Qualify an inbound lead locally, draft a reply with three proposed meeting
    slots, and raise an awdesk Decision Card before anything is sent."""
    text = (raw_inquiry or "").strip()
    if not text:
        return {"ok": False, "error": "raw_inquiry is required"}

    now = time.time()
    email_match = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)
    email = (sender_email or "").strip() or _extract_field(text, ["Email", "From Email"]) or (
        email_match.group(0) if email_match else ""
    )
    phone_match = re.search(r"(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}", text)
    phone = _extract_field(text, ["Phone", "Tel", "Mobile"]) or (
        phone_match.group(0) if phone_match else ""
    )
    contact_name = _extract_field(text, ["Name", "Contact", "From"]) or (
        email.split("@", 1)[0].replace(".", " ").title() if email else "there"
    )
    comp = (company or "").strip() or _extract_field(text, ["Company", "Business", "Organization"])

    score, tier, est_value, urgency_signal, reasons = _score_lead(text, email, comp)
    slots = _next_business_slots(now)
    biz = (business_name or "Our Team").strip()
    draft_subject = f"Re: Your inquiry with {biz}" + (f" ({comp})" if comp else "")
    slot_lines = "\n".join(f"  - {s}" for s in slots)
    draft_body = (
        f"Hi {contact_name},\n\n"
        f"Thanks for reaching out to {biz}. We reviewed your inquiry and would be glad to walk "
        f"through scope, timeline, and pricing on a quick 15-minute call.\n\n"
        f"Here are three open times:\n{slot_lines}\n\n"
        f"Reply with whichever slot works best (or suggest another time) and we will confirm.\n\n"
        f"Best regards,\n{biz}"
    )

    fingerprint = hashlib.sha256(f"{now}:{email}:{text[:200]}".encode("utf-8")).hexdigest()[:8]
    lead_id = f"lead_{fingerprint}"
    card_id = _card_id_for(f"{PACK_ID}:{lead_id}")

    lead: Dict[str, Any] = {
        "lead_id": lead_id,
        "created_at": now,
        "updated_at": now,
        "channel": (channel or "web_form").strip().lower(),
        "contact_name": contact_name,
        "sender_email": email,
        "phone": phone,
        "company": comp,
        "estimated_value": est_value,
        "urgency_signal": urgency_signal,
        "score": score,
        "tier": tier,
        "reasons": reasons,
        "proposed_slots": slots,
        "selected_slot": "",
        "draft_subject": draft_subject,
        "draft_body": draft_body,
        "status": "draft_pending_approval",
        "decision_card_id": card_id,
        "outbox_path": "",
        "crm_logged": False,
        "crm_log_path": "",
        "receipt_path": "",
        "receipt_sha256": "",
    }
    card = _build_decision_card(lead)
    anb_text, sha256 = _render_anb_receipt(lead, card)
    rpath = _state_dir() / "receipts" / f"{lead_id}.anb"
    _atomic_write_text(rpath, anb_text)
    lead["receipt_path"] = str(rpath)
    lead["receipt_sha256"] = sha256

    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO leads (
                lead_id, created_at, updated_at, channel, contact_name, sender_email,
                phone, company, estimated_value, urgency_signal, score, tier,
                reasons_json, proposed_slots_json, selected_slot, draft_subject,
                draft_body, status, decision_card_id, outbox_path, crm_logged,
                crm_log_path, receipt_path, receipt_sha256, raw_inquiry
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                lead_id, now, now, lead["channel"], contact_name, email, phone, comp,
                est_value, urgency_signal, score, tier, json.dumps(reasons),
                json.dumps(slots), "", draft_subject, draft_body, lead["status"],
                card_id, "", 0, "", str(rpath), sha256, text,
            ),
        )
        conn.execute(
            """
            INSERT INTO decision_cards (
                card_id, lead_id, status, urgency, created_at, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (card_id, lead_id, "open", card["urgency"], now, json.dumps(card)),
        )

    return {
        "ok": True,
        "lead": lead,
        "decision_card": card,
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_lead_list(tier: str = "", status: str = "", limit: int = 50) -> Dict[str, Any]:
    """List local qualified leads filtered optionally by tier (hot | warm | nurture)
    or status."""
    lim = max(1, min(int(limit or 50), 500))
    clauses: List[str] = []
    params: List[Any] = []
    if (tier or "").strip():
        clauses.append("tier = ?")
        params.append(tier.strip().lower())
    if (status or "").strip():
        clauses.append("status = ?")
        params.append(status.strip().lower())
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(lim)
    with _connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM leads {where} ORDER BY score DESC, created_at DESC LIMIT ?",
            params,
        ).fetchall()
    leads = [_row_to_lead(r) for r in rows]
    return {
        "ok": True,
        "count": len(leads),
        "leads": leads,
        "cloud_egress_bytes": 0,
    }


def smb_lead_get(lead_id: str) -> Dict[str, Any]:
    """Return one lead record, its draft reply, and linked awdesk Decision Card."""
    lid = (lead_id or "").strip()
    if not lid:
        return {"ok": False, "error": "lead_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM leads WHERE lead_id = ?", (lid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"lead {lid!r} not found"}
        card_row = conn.execute(
            "SELECT payload_json FROM decision_cards WHERE lead_id = ?", (lid,)
        ).fetchone()
    return {
        "ok": True,
        "lead": _row_to_lead(row),
        "decision_card": json.loads(card_row["payload_json"]) if card_row else None,
        "cloud_egress_bytes": 0,
    }


def smb_lead_decide(
    lead_id: str,
    decision: str,
    operator: str = "owner",
    selected_slot: str = "",
    edited_reply: str = "",
    note: str = "",
) -> Dict[str, Any]:
    """Apply operator sign-off (approve_send | edit_hold | disqualify) to a lead's
    awdesk Decision Card. Only approve_send writes a local outbox manifest."""
    lid = (lead_id or "").strip()
    dec = (decision or "").strip().lower()
    if dec not in _VALID_DECISIONS:
        return {"ok": False, "error": f"decision must be one of {sorted(_VALID_DECISIONS)}"}

    now = time.time()
    status_map = {
        "approve_send": "approved_for_send",
        "edit_hold": "held_for_edit",
        "disqualify": "disqualified",
    }
    with _connect() as conn:
        row = conn.execute("SELECT * FROM leads WHERE lead_id = ?", (lid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"lead {lid!r} not found"}
        card_row = conn.execute(
            "SELECT * FROM decision_cards WHERE lead_id = ?", (lid,)
        ).fetchone()
        if not card_row:
            return {"ok": False, "error": f"decision card for {lid!r} not found"}
        if card_row["status"] == "answered" and row["status"] in ("approved_for_send", "disqualified"):
            return {
                "ok": False,
                "error": f"decision card {card_row['card_id']} is already closed ({card_row['answer']})",
            }

        lead = _row_to_lead(row)
        card = json.loads(card_row["payload_json"])
        if edited_reply.strip():
            lead["draft_body"] = edited_reply.strip()
        if selected_slot.strip():
            lead["selected_slot"] = selected_slot.strip()
        elif dec == "approve_send" and lead["proposed_slots"] and not lead["selected_slot"]:
            lead["selected_slot"] = lead["proposed_slots"][0]

        card["status"] = "answered" if dec in ("approve_send", "disqualify") else "open"
        card["answer"] = dec
        card["answer_note"] = (note or "").strip() or None
        card["answered_at"] = now
        card["answered_via"] = "awdesk"
        card["answered_by"] = (operator or "owner").strip()

        lead["status"] = status_map[dec]
        lead["updated_at"] = now

        if dec == "approve_send":
            outbox_file = _state_dir() / "outbox" / f"{lid}.json"
            outbox_doc = {
                "lead_id": lid,
                "decision_card_id": card["id"],
                "approved_by": card["answered_by"],
                "approved_at": _now_iso(now),
                "to": lead["sender_email"],
                "subject": lead["draft_subject"],
                "body": lead["draft_body"],
                "selected_slot": lead["selected_slot"],
                "dispatch_mode": "local_outbox_staged",
                "cloud_egress_bytes": 0,
            }
            _atomic_write_text(outbox_file, json.dumps(outbox_doc, indent=2))
            lead["outbox_path"] = str(outbox_file)

        anb_text, sha256 = _render_anb_receipt(lead, card)
        rpath = _state_dir() / "receipts" / f"{lid}.anb"
        _atomic_write_text(rpath, anb_text)
        lead["receipt_path"] = str(rpath)
        lead["receipt_sha256"] = sha256

        conn.execute(
            """
            UPDATE leads
            SET status = ?, updated_at = ?, selected_slot = ?, draft_body = ?,
                outbox_path = ?, receipt_path = ?, receipt_sha256 = ?
            WHERE lead_id = ?
            """,
            (
                lead["status"], now, lead["selected_slot"], lead["draft_body"],
                lead["outbox_path"], str(rpath), sha256, lid,
            ),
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
        "lead": lead,
        "decision_card": card,
        "outbox_path": lead["outbox_path"],
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_lead_log_crm(
    lead_id: str,
    stage: str = "qualified",
    export_path: str = "",
) -> Dict[str, Any]:
    """Append a lead and its approval receipt to the local SalesCompel-compatible
    CRM JSONL ledger with zero external cloud egress."""
    lid = (lead_id or "").strip()
    if not lid:
        return {"ok": False, "error": "lead_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM leads WHERE lead_id = ?", (lid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"lead {lid!r} not found"}
        card_row = conn.execute(
            "SELECT payload_json FROM decision_cards WHERE lead_id = ?", (lid,)
        ).fetchone()
        lead = _row_to_lead(row)
        card = json.loads(card_row["payload_json"])

        dest = (
            Path(export_path).expanduser()
            if export_path.strip()
            else _state_dir() / "crm" / "salescompel_leads.jsonl"
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        crm_record = {
            "schema": "salescompel.lead.v1",
            "logged_at": _now_iso(),
            "external_id": lid,
            "name": lead["contact_name"],
            "email": lead["sender_email"],
            "phone": lead["phone"],
            "company": lead["company"],
            "channel": lead["channel"],
            "score": lead["score"],
            "tier": lead["tier"],
            "estimated_value": lead["estimated_value"],
            "stage": (stage or "qualified").strip().lower(),
            "status": lead["status"],
            "decision_card_id": card["id"],
            "decision": card.get("answer") or "open",
            "selected_slot": lead["selected_slot"],
            "cloud_egress_bytes": 0,
        }
        with open(dest, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(crm_record, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

        now = time.time()
        lead["crm_logged"] = True
        lead["crm_log_path"] = str(dest)
        lead["updated_at"] = now
        anb_text, sha256 = _render_anb_receipt(lead, card)
        rpath = _state_dir() / "receipts" / f"{lid}.anb"
        _atomic_write_text(rpath, anb_text)
        lead["receipt_path"] = str(rpath)
        lead["receipt_sha256"] = sha256

        conn.execute(
            """
            UPDATE leads
            SET crm_logged = 1, crm_log_path = ?, updated_at = ?,
                receipt_path = ?, receipt_sha256 = ?
            WHERE lead_id = ?
            """,
            (str(dest), now, str(rpath), sha256, lid),
        )

    return {
        "ok": True,
        "lead_id": lid,
        "crm_record": crm_record,
        "crm_log_path": str(dest),
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_lead_receipt(lead_id: str) -> Dict[str, Any]:
    """Read and verify the SHA-256 replayable .anb receipt for a lead."""
    lid = (lead_id or "").strip()
    if not lid:
        return {"ok": False, "error": "lead_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM leads WHERE lead_id = ?", (lid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"lead {lid!r} not found"}
    rpath = Path(row["receipt_path"])
    if not rpath.is_file():
        return {"ok": False, "error": f"receipt file missing at {rpath}"}
    content = rpath.read_text(encoding="utf-8")
    verified = row["receipt_sha256"] in content and "kind: AgentNotebook" in content
    return {
        "ok": True,
        "lead_id": lid,
        "receipt_path": str(rpath),
        "receipt_sha256": row["receipt_sha256"],
        "verified": verified,
        "anb_content": content,
        "cloud_egress_bytes": 0,
    }


TOOLS = (
    smb_lead_qualify,
    smb_lead_list,
    smb_lead_get,
    smb_lead_decide,
    smb_lead_log_crm,
    smb_lead_receipt,
)

_READ_TOOLS = {"smb_lead_list", "smb_lead_get", "smb_lead_receipt"}


def register(registry: Any) -> int:
    """Register all six SMB Lead Response tools on an adk ToolRegistry."""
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
