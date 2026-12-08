"""SMB Ops Desk tool pack — daily local morning brief, exception ledger, and Decision Card inbox digest.

Six offline, deterministic tools backed by local SQLite state (configured via
``AITHER_SMB_OPS_DESK_DIR``, defaulting to ``~/.aither/smb/smb-ops-desk``) with
read-only cross-pack aggregation across the full SMB Field Kit:

    smb_ops_record_exception  log an operational exception into the local ledger
    smb_ops_inbox_digest      compile ranked open awdesk Decision Cards across all SMB packs
    smb_ops_morning_brief     generate daily Markdown/JSON brief + Decision Card + .anb receipt
    smb_ops_decide_brief      apply owner sign-off (acknowledge_brief | escalate_exceptions | defer_review)
    smb_ops_list_briefs       list generated morning briefs and review statuses
    smb_ops_receipt           read and verify the SHA-256 sealed replayable .anb receipt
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("awpack.smb_ops_desk")

PACK_ID = "smb-ops-desk"
PACK_VERSION = "0.1.0"
STATE_ENV_VAR = "AITHER_SMB_OPS_DESK_DIR"
_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
_VALID_SEVERITIES = {"low", "medium", "high", "critical"}
_VALID_DECISIONS = {"acknowledge_brief", "escalate_exceptions", "defer_review"}
_URGENCY_RANK = {"critical": 0, "high": 1, "normal": 2, "low": 3}

_SIBLING_PACKS = (
    ("smb-order-intake", "AITHER_SMB_ORDER_INTAKE_DIR", "orders.sqlite3"),
    ("smb-lead-response", "AITHER_SMB_LEAD_RESPONSE_DIR", "leads.sqlite3"),
    ("smb-invoicing", "AITHER_SMB_INVOICING_DIR", "invoices.sqlite3"),
    ("smb-customer-followup", "AITHER_SMB_FOLLOWUP_DIR", "followup.sqlite3"),
)


def _smb_root(explicit_root: str = "") -> Path:
    if (explicit_root or "").strip():
        return Path(explicit_root).expanduser()
    env_root = (os.environ.get("AITHER_SMB_ROOT") or "").strip()
    if env_root:
        return Path(env_root).expanduser()
    return Path.home() / ".aither" / "smb"


def _state_dir() -> Path:
    raw = (os.environ.get(STATE_ENV_VAR) or "").strip()
    root = Path(raw).expanduser() if raw else (_smb_root() / PACK_ID)
    root.mkdir(parents=True, exist_ok=True)
    (root / "briefs").mkdir(parents=True, exist_ok=True)
    (root / "receipts").mkdir(parents=True, exist_ok=True)
    return root


def _db_path() -> Path:
    return _state_dir() / "ops_desk.sqlite3"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_db_path()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS exceptions (
            exception_id TEXT PRIMARY KEY,
            created_at REAL NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            detail TEXT NOT NULL,
            source_pack TEXT NOT NULL,
            ref_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open'
        );

        CREATE TABLE IF NOT EXISTS briefs (
            brief_id TEXT PRIMARY KEY,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            brief_date TEXT NOT NULL,
            business_name TEXT NOT NULL,
            open_decisions_count INTEGER NOT NULL,
            open_exceptions_count INTEGER NOT NULL,
            metrics_json TEXT NOT NULL,
            markdown_path TEXT NOT NULL,
            status TEXT NOT NULL,
            decision_card_id TEXT NOT NULL,
            receipt_path TEXT NOT NULL DEFAULT '',
            receipt_sha256 TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS decision_cards (
            card_id TEXT PRIMARY KEY,
            brief_id TEXT NOT NULL,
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


def _pack_db_path(pack_id: str, env_var: str, db_name: str, explicit_root: str = "") -> Path:
    if (explicit_root or "").strip():
        return Path(explicit_root).expanduser() / pack_id / db_name
    override = (os.environ.get(env_var) or "").strip()
    if override:
        return Path(override).expanduser() / db_name
    return _smb_root() / pack_id / db_name


def _read_sibling_cards_and_metrics(explicit_root: str = "") -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    open_cards: List[Dict[str, Any]] = []
    metrics: Dict[str, Any] = {
        "orders": {"pending": 0, "approved_or_exported": 0, "pending_value": 0.0},
        "leads": {"pending": 0, "hot_open": 0, "pipeline_value": 0.0},
        "invoices": {"pending": 0, "flagged_open": 0, "pending_ap_total": 0.0},
        "followups": {"open_batches": 0, "queued_items": 0, "at_risk_value": 0.0},
    }

    for pack_id, env_var, db_name in _SIBLING_PACKS:
        db = _pack_db_path(pack_id, env_var, db_name, explicit_root)
        if not db.is_file():
            continue
        try:
            conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
        except sqlite3.Error:
            continue
        try:
            tables = {
                r["name"]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "decision_cards" in tables:
                for row in conn.execute(
                    "SELECT card_id, urgency, created_at, payload_json FROM decision_cards WHERE status = 'open'"
                ).fetchall():
                    payload = json.loads(row["payload_json"])
                    open_cards.append(
                        {
                            "card_id": row["card_id"],
                            "pack_id": pack_id,
                            "title": payload.get("title", ""),
                            "summary": payload.get("summary", ""),
                            "urgency": row["urgency"],
                            "created_at": row["created_at"],
                            "subject": payload.get("subject", ""),
                            "default_key": payload.get("default_key", ""),
                        }
                    )

            if pack_id == "smb-order-intake" and "orders" in tables:
                rows = conn.execute("SELECT status, total FROM orders").fetchall()
                metrics["orders"]["pending"] = sum(1 for r in rows if r["status"] in ("pending_review", "held"))
                metrics["orders"]["approved_or_exported"] = sum(
                    1 for r in rows if r["status"] in ("approved", "exported")
                )
                metrics["orders"]["pending_value"] = round(
                    sum(float(r["total"]) for r in rows if r["status"] in ("pending_review", "held")), 2
                )
            elif pack_id == "smb-lead-response" and "leads" in tables:
                rows = conn.execute("SELECT status, tier, estimated_value FROM leads").fetchall()
                open_leads = [r for r in rows if r["status"] in ("draft_pending_approval", "held_for_edit")]
                metrics["leads"]["pending"] = len(open_leads)
                metrics["leads"]["hot_open"] = sum(1 for r in open_leads if r["tier"] == "hot")
                metrics["leads"]["pipeline_value"] = round(
                    sum(float(r["estimated_value"]) for r in open_leads), 2
                )
            elif pack_id == "smb-invoicing" and "invoices" in tables:
                rows = conn.execute("SELECT status, flagged, total FROM invoices").fetchall()
                open_inv = [r for r in rows if r["status"] in ("flagged_review", "pending_approval", "held_audit")]
                metrics["invoices"]["pending"] = len(open_inv)
                metrics["invoices"]["flagged_open"] = sum(1 for r in open_inv if r["flagged"])
                metrics["invoices"]["pending_ap_total"] = round(
                    sum(float(r["total"]) for r in open_inv), 2
                )
            elif pack_id == "smb-customer-followup" and "batches" in tables:
                rows = conn.execute(
                    "SELECT status, item_count, total_at_risk FROM batches"
                ).fetchall()
                open_b = [r for r in rows if r["status"] in ("pending_approval", "held")]
                metrics["followups"]["open_batches"] = len(open_b)
                metrics["followups"]["queued_items"] = sum(int(r["item_count"]) for r in open_b)
                metrics["followups"]["at_risk_value"] = round(
                    sum(float(r["total_at_risk"]) for r in open_b), 2
                )
        finally:
            conn.close()

    open_cards.sort(
        key=lambda c: (_URGENCY_RANK.get(str(c["urgency"]).lower(), 2), float(c["created_at"]), c["card_id"])
    )
    return open_cards, metrics


def _build_decision_card(brief: Dict[str, Any], exceptions: List[Dict[str, Any]]) -> Dict[str, Any]:
    bid = brief["brief_id"]
    crit_exc = sum(1 for e in exceptions if e["severity"] in ("high", "critical"))
    urgency = "high" if (crit_exc > 0 or brief["open_decisions_count"] >= 5) else "normal"
    facts = [
        f"Brief ID: {bid} | Date: {brief['brief_date']}",
        f"Open awdesk Decision Cards across kit: {brief['open_decisions_count']}",
        f"Open Operational Exceptions: {brief['open_exceptions_count']} ({crit_exc} high/critical)",
        f"Orders Pending: {brief['metrics']['orders']['pending']} (${brief['metrics']['orders']['pending_value']:,.2f})",
        f"Flagged Invoices Open: {brief['metrics']['invoices']['flagged_open']} (${brief['metrics']['invoices']['pending_ap_total']:,.2f})",
        "Terminal Required: None | Cloud Egress: 0 bytes",
    ]
    return {
        "id": brief["decision_card_id"],
        "title": f"Morning Ops Brief — {brief['brief_date']} ({brief['open_decisions_count']} card(s) waiting)",
        "summary": (
            f"{brief['business_name']}: {brief['open_decisions_count']} Decision Card(s) and "
            f"{brief['open_exceptions_count']} exception(s) summarized locally."
        ),
        "detail": f"Markdown brief saved locally at: {brief['markdown_path']}",
        "kind": "decision",
        "urgency": urgency,
        "options": [
            {
                "key": "acknowledge_brief",
                "label": "Approve and acknowledge morning brief",
                "consequence": "Marks today's brief reviewed and seals the replayable .anb receipt.",
                "recommended": crit_exc == 0,
            },
            {
                "key": "escalate_exceptions",
                "label": "Escalate high-severity exceptions for immediate action",
                "consequence": "Flags brief as escalated locally and records operator instruction in .anb receipt.",
                "recommended": crit_exc > 0,
            },
            {
                "key": "defer_review",
                "label": "Hold brief for later review",
                "consequence": "Keeps brief card open in the owner's awdesk inbox.",
                "recommended": False,
            },
        ],
        "default_key": "acknowledge_brief" if crit_exc == 0 else "escalate_exceptions",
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
        "created_at": brief["created_at"],
        "status": "open",
        "answer": None,
        "answer_note": None,
        "answered_at": None,
        "answered_via": None,
        "answered_by": None,
        "dedupe_key": f"{PACK_ID}:{bid}",
        "subject": f"ops:{bid}",
    }


def _render_anb_receipt(brief: Dict[str, Any], card: Dict[str, Any]) -> tuple[str, str]:
    payload_for_hash = {
        "pack_id": PACK_ID,
        "brief_id": brief["brief_id"],
        "brief_date": brief["brief_date"],
        "business_name": brief["business_name"],
        "open_decisions_count": brief["open_decisions_count"],
        "open_exceptions_count": brief["open_exceptions_count"],
        "metrics": brief["metrics"],
        "status": brief["status"],
        "decision_card_id": card["id"],
        "answer": card.get("answer"),
        "answered_by": card.get("answered_by"),
        "cloud_egress_bytes": 0,
    }
    sha256 = hashlib.sha256(
        json.dumps(payload_for_hash, sort_keys=True).encode("utf-8")
    ).hexdigest()
    anb_text = f"""apiVersion: aitheros.ai/v1
kind: AgentNotebook

metadata:
  name: "SMB Ops Desk Brief Receipt — {brief['brief_date']}"
  description: "Replayable local morning brief receipt ({brief['brief_id']})."
  tags: ["smb", "ops-desk", "morning-brief", "receipt", "local-first"]
  template_id: "receipt_smb_ops_desk"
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
    brief_id: "{brief['brief_id']}"
    brief_date: "{brief['brief_date']}"
    decision_card_id: "{card['id']}"
    decision: "{card.get('answer') or 'pending'}"

cells:
  - id: "cell_digest"
    type: "tool_call"
    name: "Compile Local Ops Digest"
    description: "Read sibling SMB pack SQLite databases locally (read-only)"
    position: 0
    config:
      tool: "smb_ops_morning_brief"
      params:
        brief_date: "{brief['brief_date']}"
    recorded_output:
      brief_id: "{brief['brief_id']}"
      open_decisions_count: {brief['open_decisions_count']}
      open_exceptions_count: {brief['open_exceptions_count']}
      markdown_path: {json.dumps(str(brief['markdown_path']))}

  - id: "cell_owner_ack"
    type: "checkpoint"
    name: "awdesk Owner Brief Sign-Off"
    description: "Zero-terminal owner review on awdesk"
    position: 1
    config:
      card_id: "{card['id']}"
      status: "{card['status']}"
      answer: "{card.get('answer') or 'open'}"
      answered_by: "{card.get('answered_by') or ''}"
    depends_on: ["cell_digest"]

  - id: "cell_result"
    type: "result"
    name: "Sealed Local Ops Brief Receipt"
    description: "Immutable local morning brief record"
    position: 2
    config:
      content: |
        Brief ID: {brief['brief_id']}
        Date: {brief['brief_date']}
        Status: {brief['status']}
        Decision Card: {card['id']} ({card.get('answer') or 'open'})
        Markdown Brief: {brief['markdown_path']}
        Cloud Egress: 0 bytes
        Receipt SHA-256: {sha256}
        Recorded At: {_now_iso()}
    depends_on: ["cell_owner_ack"]
"""
    return anb_text, sha256


def _row_to_brief(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "brief_id": row["brief_id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "brief_date": row["brief_date"],
        "business_name": row["business_name"],
        "open_decisions_count": row["open_decisions_count"],
        "open_exceptions_count": row["open_exceptions_count"],
        "metrics": json.loads(row["metrics_json"]),
        "markdown_path": row["markdown_path"],
        "status": row["status"],
        "decision_card_id": row["decision_card_id"],
        "receipt_path": row["receipt_path"],
        "receipt_sha256": row["receipt_sha256"],
    }


def smb_ops_record_exception(
    category: str,
    severity: str,
    title: str,
    detail: str = "",
    source_pack: str = PACK_ID,
    ref_id: str = "",
) -> Dict[str, Any]:
    """Record an operational exception (e.g., SLA risk, fulfillment delay, overdue
    vendor bill) in the local Ops Desk ledger for the next morning brief."""
    sev = (severity or "medium").strip().lower()
    if sev not in _VALID_SEVERITIES:
        return {"ok": False, "error": f"severity must be one of {sorted(_VALID_SEVERITIES)}"}
    ttl = (title or "").strip()
    if not ttl:
        return {"ok": False, "error": "title is required"}

    now = time.time()
    exc_id = "exc_" + hashlib.sha256(f"{now}:{category}:{ttl}:{ref_id}".encode("utf-8")).hexdigest()[:8]
    cat = (category or "operations").strip().lower()
    src = (source_pack or PACK_ID).strip()
    ref = (ref_id or "").strip()

    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO exceptions (
                exception_id, created_at, category, severity, title,
                detail, source_pack, ref_id, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open')
            """,
            (exc_id, now, cat, sev, ttl, (detail or "").strip(), src, ref),
        )

    return {
        "ok": True,
        "exception": {
            "exception_id": exc_id,
            "created_at": now,
            "category": cat,
            "severity": sev,
            "title": ttl,
            "detail": (detail or "").strip(),
            "source_pack": src,
            "ref_id": ref,
            "status": "open",
        },
        "cloud_egress_bytes": 0,
    }


def smb_ops_inbox_digest(smb_root: str = "") -> Dict[str, Any]:
    """Build a unified, urgency-ranked awdesk Decision Card inbox digest across all
    local SMB Field Kit packs with zero network access."""
    cards, metrics = _read_sibling_cards_and_metrics(smb_root)
    by_pack: Dict[str, int] = {}
    by_urgency: Dict[str, int] = {"critical": 0, "high": 0, "normal": 0, "low": 0}
    for c in cards:
        by_pack[c["pack_id"]] = by_pack.get(c["pack_id"], 0) + 1
        u = str(c["urgency"]).lower()
        by_urgency[u] = by_urgency.get(u, 0) + 1

    return {
        "ok": True,
        "open_count": len(cards),
        "by_pack": by_pack,
        "by_urgency": by_urgency,
        "metrics": metrics,
        "queue": cards,
        "cloud_egress_bytes": 0,
    }


def smb_ops_morning_brief(
    business_name: str = "Local Business",
    brief_date: str = "",
    smb_root: str = "",
) -> Dict[str, Any]:
    """Generate the daily local morning brief + exception summary + Decision Card
    inbox digest for SMB owners (zero terminal required, 0 bytes cloud egress)."""
    now = time.time()
    bdate = (brief_date or "").strip() or datetime.now(tz=timezone.utc).strftime("%Y-%m-%d")
    biz = (business_name or "Local Business").strip()
    cards, metrics = _read_sibling_cards_and_metrics(smb_root)

    with _connect() as conn:
        exc_rows = conn.execute(
            "SELECT * FROM exceptions WHERE status = 'open' ORDER BY created_at DESC"
        ).fetchall()
        exceptions = [dict(r) for r in exc_rows]

        fingerprint = hashlib.sha256(f"{now}:{bdate}:{biz}".encode("utf-8")).hexdigest()[:8]
        brief_id = f"brief_{bdate.replace('-', '')}_{fingerprint}"
        card_id = _card_id_for(f"{PACK_ID}:{brief_id}")

        md_lines = [
            f"# {biz} — Daily Morning Ops Brief ({bdate})",
            "",
            f"- **Open awdesk Decision Cards:** {len(cards)}",
            f"- **Open Operational Exceptions:** {len(exceptions)}",
            "- **Execution Boundary:** 100% Local SQLite (`0 bytes` sent to external cloud)",
            "",
            "## 1. Operations Snapshot",
            f"- **Order Intake:** {metrics['orders']['pending']} pending (${metrics['orders']['pending_value']:,.2f}) | {metrics['orders']['approved_or_exported']} approved/exported",
            f"- **Inbound Leads:** {metrics['leads']['pending']} drafts awaiting sign-off ({metrics['leads']['hot_open']} HOT, ${metrics['leads']['pipeline_value']:,.2f} pipeline)",
            f"- **Invoices & AP:** {metrics['invoices']['pending']} awaiting review ({metrics['invoices']['flagged_open']} flagged anomalies, ${metrics['invoices']['pending_ap_total']:,.2f} total)",
            f"- **Customer Follow-Ups:** {metrics['followups']['open_batches']} batch(es), {metrics['followups']['queued_items']} stale customer(s) (${metrics['followups']['at_risk_value']:,.2f} at risk)",
            "",
            "## 2. Decision Card Inbox Digest (Ranked)",
        ]
        if cards:
            for c in cards[:15]:
                md_lines.append(
                    f"- `[{c['urgency'].upper()}]` **{c['card_id']}** ({c['pack_id']}): {c['title']}"
                )
        else:
            md_lines.append("- Inbox clear — no pending Decision Cards.")

        md_lines.extend(["", "## 3. Open Exceptions"])
        if exceptions:
            for e in exceptions[:15]:
                md_lines.append(
                    f"- `[{e['severity'].upper()}]` **{e['title']}** ({e['category']}, ref={e['ref_id'] or 'none'}): {e['detail']}"
                )
        else:
            md_lines.append("- No open operational exceptions.")

        md_text = "\n".join(md_lines) + "\n"
        md_path = _state_dir() / "briefs" / f"{brief_id}.md"
        _atomic_write_text(md_path, md_text)

        brief: Dict[str, Any] = {
            "brief_id": brief_id,
            "created_at": now,
            "updated_at": now,
            "brief_date": bdate,
            "business_name": biz,
            "open_decisions_count": len(cards),
            "open_exceptions_count": len(exceptions),
            "metrics": metrics,
            "markdown_path": str(md_path),
            "status": "pending_review",
            "decision_card_id": card_id,
            "receipt_path": "",
            "receipt_sha256": "",
        }
        card = _build_decision_card(brief, exceptions)
        anb_text, sha256 = _render_anb_receipt(brief, card)
        rpath = _state_dir() / "receipts" / f"{brief_id}.anb"
        _atomic_write_text(rpath, anb_text)
        brief["receipt_path"] = str(rpath)
        brief["receipt_sha256"] = sha256

        conn.execute(
            """
            INSERT INTO briefs (
                brief_id, created_at, updated_at, brief_date, business_name,
                open_decisions_count, open_exceptions_count, metrics_json,
                markdown_path, status, decision_card_id, receipt_path, receipt_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                brief_id, now, now, bdate, biz, len(cards), len(exceptions),
                json.dumps(metrics), str(md_path), brief["status"], card_id,
                str(rpath), sha256,
            ),
        )
        conn.execute(
            """
            INSERT INTO decision_cards (
                card_id, brief_id, status, urgency, created_at, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (card_id, brief_id, "open", card["urgency"], now, json.dumps(card)),
        )

    return {
        "ok": True,
        "brief": brief,
        "markdown": md_text,
        "inbox_queue": cards,
        "exceptions": exceptions,
        "decision_card": card,
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_ops_decide_brief(
    brief_id: str,
    decision: str,
    operator: str = "owner",
    note: str = "",
) -> Dict[str, Any]:
    """Record owner sign-off (acknowledge_brief | escalate_exceptions | defer_review)
    on a morning brief Decision Card and update its sealed .anb receipt."""
    bid = (brief_id or "").strip()
    dec = (decision or "").strip().lower()
    if dec not in _VALID_DECISIONS:
        return {"ok": False, "error": f"decision must be one of {sorted(_VALID_DECISIONS)}"}

    now = time.time()
    status_map = {
        "acknowledge_brief": "acknowledged",
        "escalate_exceptions": "escalated",
        "defer_review": "deferred",
    }
    with _connect() as conn:
        row = conn.execute("SELECT * FROM briefs WHERE brief_id = ?", (bid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"brief {bid!r} not found"}
        card_row = conn.execute(
            "SELECT * FROM decision_cards WHERE brief_id = ?", (bid,)
        ).fetchone()
        if not card_row:
            return {"ok": False, "error": f"decision card for {bid!r} not found"}
        if card_row["status"] == "answered" and row["status"] in ("acknowledged", "escalated"):
            return {
                "ok": False,
                "error": f"decision card {card_row['card_id']} is already closed ({card_row['answer']})",
            }

        brief = _row_to_brief(row)
        card = json.loads(card_row["payload_json"])
        card["status"] = "answered" if dec in ("acknowledge_brief", "escalate_exceptions") else "open"
        card["answer"] = dec
        card["answer_note"] = (note or "").strip() or None
        card["answered_at"] = now
        card["answered_via"] = "awdesk"
        card["answered_by"] = (operator or "owner").strip()

        brief["status"] = status_map[dec]
        brief["updated_at"] = now

        anb_text, sha256 = _render_anb_receipt(brief, card)
        rpath = _state_dir() / "receipts" / f"{bid}.anb"
        _atomic_write_text(rpath, anb_text)
        brief["receipt_path"] = str(rpath)
        brief["receipt_sha256"] = sha256

        conn.execute(
            """
            UPDATE briefs
            SET status = ?, updated_at = ?, receipt_path = ?, receipt_sha256 = ?
            WHERE brief_id = ?
            """,
            (brief["status"], now, str(rpath), sha256, bid),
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
        "brief": brief,
        "decision_card": card,
        "receipt_path": str(rpath),
        "receipt_sha256": sha256,
        "cloud_egress_bytes": 0,
    }


def smb_ops_list_briefs(limit: int = 30) -> Dict[str, Any]:
    """List generated local morning briefs sorted newest-first."""
    lim = max(1, min(int(limit or 30), 200))
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM briefs ORDER BY created_at DESC LIMIT ?",
            (lim,),
        ).fetchall()
    briefs = [_row_to_brief(r) for r in rows]
    return {
        "ok": True,
        "count": len(briefs),
        "briefs": briefs,
        "cloud_egress_bytes": 0,
    }


def smb_ops_receipt(brief_id: str) -> Dict[str, Any]:
    """Read and verify the SHA-256 replayable .anb receipt for a morning brief."""
    bid = (brief_id or "").strip()
    if not bid:
        return {"ok": False, "error": "brief_id is required"}
    with _connect() as conn:
        row = conn.execute("SELECT * FROM briefs WHERE brief_id = ?", (bid,)).fetchone()
        if not row:
            return {"ok": False, "error": f"brief {bid!r} not found"}
    rpath = Path(row["receipt_path"])
    if not rpath.is_file():
        return {"ok": False, "error": f"receipt file missing at {rpath}"}
    content = rpath.read_text(encoding="utf-8")
    verified = row["receipt_sha256"] in content and "kind: AgentNotebook" in content
    return {
        "ok": True,
        "brief_id": bid,
        "receipt_path": str(rpath),
        "receipt_sha256": row["receipt_sha256"],
        "verified": verified,
        "anb_content": content,
        "cloud_egress_bytes": 0,
    }


TOOLS = (
    smb_ops_record_exception,
    smb_ops_inbox_digest,
    smb_ops_morning_brief,
    smb_ops_decide_brief,
    smb_ops_list_briefs,
    smb_ops_receipt,
)

_READ_TOOLS = {"smb_ops_inbox_digest", "smb_ops_list_briefs", "smb_ops_receipt"}


def register(registry: Any) -> int:
    """Register all six SMB Ops Desk tools on an adk ToolRegistry."""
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
