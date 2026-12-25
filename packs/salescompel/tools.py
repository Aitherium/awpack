"""Decision-Card-gated CRM tools for SalesCompel & sovereign local CRM ledgers."""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)
VALID_STAGES = ("lead", "qualified", "proposal", "negotiation", "closed_won", "closed_lost")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _resolve_ledger(ledger_path: str = "") -> Path:
    path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "crm" / "salescompel_ledger.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _read_ledger(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"deals": [], "pending_cards": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            data.setdefault("deals", [])
            data.setdefault("pending_cards", [])
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read CRM ledger %s: %s", path, exc)
    return {"deals": [], "pending_cards": []}


def _write_ledger_0600(path: Path, data: dict[str, Any]) -> None:
    raw = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped for %s: %s", path, exc)


def _probe_salescompel_http(base_url: str) -> int:
    url = (base_url or os.environ.get("SALESCOMPEL_BASE_URL") or "https://127.0.0.1:8088").rstrip("/")
    parsed = urllib.parse.urlparse(url)
    ctx = None
    if url.lower().startswith("https://"):
        ctx = ssl.create_default_context()
        if (parsed.hostname or "").lower() in ("127.0.0.1", "localhost", "::1"):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "awpack-salescompel/0.2.0"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=2.0) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0


def crm_pipeline_summary(
    stage: str = "",
    base_url: str = "",
    ledger_path: str = "",
) -> dict[str, Any]:
    """Summarize CRM pipeline by stage and total estimated USD value from sovereign ledger."""
    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    deals = [d for d in ledger.get("deals", []) if isinstance(d, dict)]
    filt = (stage or "").strip().lower()
    if filt:
        deals = [d for d in deals if str(d.get("stage", "")).lower() == filt]

    by_stage: dict[str, dict[str, Any]] = {}
    total_usd = 0.0
    for deal in deals:
        st = str(deal.get("stage") or "lead").lower()
        val = float(deal.get("est_value_usd") or 0.0)
        total_usd += val
        bucket = by_stage.setdefault(st, {"count": 0, "value_usd": 0.0})
        bucket["count"] += 1
        bucket["value_usd"] = round(bucket["value_usd"] + val, 2)

    return {
        "ok": True,
        "salescompel_http_status": _probe_salescompel_http(base_url),
        "ledger_path": str(path),
        "deal_count": len(deals),
        "total_value_usd": round(total_usd, 2),
        "by_stage": by_stage,
        "deals": deals,
    }


def crm_lead_upsert(
    company: str,
    contact_name: str,
    contact_email: str,
    stage: str = "qualified",
    est_value_usd: float = 0.0,
    notes: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    ledger_path: str = "",
) -> dict[str, Any]:
    """Upsert a CRM lead behind a fail-closed Decision Card write gate (0600 ledger)."""
    comp = (company or "").strip()
    cname = (contact_name or "").strip()
    cemail = (contact_email or "").strip().lower()
    st = (stage or "qualified").strip().lower()
    if not comp or not cname or not _EMAIL_RE.match(cemail):
        return {"ok": False, "error": "company, contact_name, and valid contact_email are required"}
    if st not in VALID_STAGES:
        return {"ok": False, "error": f"stage must be one of {', '.join(VALID_STAGES)}"}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_crm_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "crm_lead_upsert",
            "company": comp,
            "contact_name": cname,
            "contact_email": cemail,
            "stage": st,
            "est_value_usd": round(float(est_value_usd), 2),
            "created_at": now,
        }
        ledger["pending_cards"].append(proposal)
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "mutated": False,
            "approval_hint": (
                f"Re-invoke crm_lead_upsert with approved=True, decision_card_id={card_id!r} "
                "after owner confirmation."
            ),
        }

    deals = ledger["deals"]
    existing = next(
        (
            d
            for d in deals
            if isinstance(d, dict) and str(d.get("contact_email", "")).lower() == cemail
        ),
        None,
    )
    if existing is not None:
        existing["company"] = comp
        existing["contact_name"] = cname
        existing["stage"] = st
        existing["est_value_usd"] = round(float(est_value_usd), 2)
        existing["notes"] = (notes or "").strip()
        existing["updated_at"] = now
        existing["decision_card_id"] = decision_card_id.strip()
        deal = existing
        action = "updated"
    else:
        deal = {
            "deal_id": f"deal_{secrets.token_hex(5)}",
            "company": comp,
            "contact_name": cname,
            "contact_email": cemail,
            "stage": st,
            "est_value_usd": round(float(est_value_usd), 2),
            "notes": (notes or "").strip(),
            "decision_card_id": decision_card_id.strip(),
            "created_at": now,
            "updated_at": now,
            "history": [{"stage": st, "at": now, "reason": "initial_upsert"}],
        }
        deals.append(deal)
        action = "created"

    _write_ledger_0600(path, ledger)
    return {
        "ok": True,
        "status": action,
        "mutated": True,
        "deal": deal,
        "ledger_path": str(path),
    }


def crm_deal_advance(
    deal_id: str,
    new_stage: str,
    reason: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    ledger_path: str = "",
) -> dict[str, Any]:
    """Advance an existing CRM deal to a new canonical stage behind a Decision Card gate."""
    did = (deal_id or "").strip()
    target_stage = (new_stage or "").strip().lower()
    if target_stage not in VALID_STAGES:
        return {"ok": False, "error": f"new_stage must be one of {', '.join(VALID_STAGES)}"}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    deal = next(
        (d for d in ledger.get("deals", []) if isinstance(d, dict) and d.get("deal_id") == did),
        None,
    )
    if deal is None:
        return {"ok": False, "error": f"Deal not found: {did}"}

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_stage_{secrets.token_hex(5)}"
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "deal_id": did,
            "current_stage": deal.get("stage"),
            "requested_stage": target_stage,
            "mutated": False,
        }

    now = datetime.now(timezone.utc).isoformat()
    prev_stage = str(deal.get("stage") or "lead")
    deal["stage"] = target_stage
    deal["updated_at"] = now
    deal["decision_card_id"] = decision_card_id.strip()
    deal.setdefault("history", []).append(
        {
            "from": prev_stage,
            "to": target_stage,
            "at": now,
            "reason": (reason or "").strip(),
            "decision_card_id": decision_card_id.strip(),
        }
    )
    _write_ledger_0600(path, ledger)
    return {
        "ok": True,
        "status": "advanced",
        "mutated": True,
        "deal_id": did,
        "previous_stage": prev_stage,
        "new_stage": target_stage,
        "ledger_path": str(path),
    }
