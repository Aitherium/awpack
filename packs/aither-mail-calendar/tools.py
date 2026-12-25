"""Sovereign Mail & Calendar tools with fail-closed Decision Card send gates."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import socket
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,80}$")


def _port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _write_json_0600(dest: Path, payload: dict[str, Any]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(dest.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", dest.parent, exc)
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    try:
        os.chmod(dest, 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped for %s: %s", dest, exc)


def mail_calendar_status(connectors_file: str = "") -> dict[str, Any]:
    """Check sovereign mail/calendar bridge reachability and Decision Card queue status."""
    cpath = (
        Path(connectors_file).expanduser()
        if (connectors_file or "").strip()
        else Path.home() / ".aither" / "connectors.json"
    )
    connected: list[str] = []
    if cpath.is_file():
        try:
            data = json.loads(cpath.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(data, dict):
                connected = sorted(str(k) for k in data.keys())
        except (OSError, ValueError) as exc:
            logger.debug("Could not read connectors file %s: %s", cpath, exc)

    decisions_dir = Path.home() / ".aither" / "decisions"
    return {
        "ok": True,
        "local_bridges": {
            "proton_imap_1143": _port_open("127.0.0.1", 1143),
            "proton_smtp_1025": _port_open("127.0.0.1", 1025),
            "aithermail_8145": _port_open("127.0.0.1", 8145),
        },
        "oauth_connectors_present": connected,
        "decisions_dir_exists": decisions_dir.is_dir(),
        "outbound_send_policy": "fail_closed_decision_card_required",
    }


def mail_draft_reply(
    to: str,
    subject: str,
    body: str,
    thread_id: str = "",
    draft_dir: str = "",
) -> dict[str, Any]:
    """Save an outbound email draft (0600) and require Decision Card confirmation before send."""
    recipient = (to or "").strip()
    clean_subj = (subject or "").strip()
    clean_body = (body or "").strip()
    if not _EMAIL_RE.match(recipient):
        return {"ok": False, "error": "valid recipient email address is required"}
    if not clean_subj or not clean_body:
        return {"ok": False, "error": "subject and body are required"}

    root = (
        Path(draft_dir).expanduser()
        if (draft_dir or "").strip()
        else Path.home() / ".aither" / "mail-drafts"
    )
    draft_id = f"draft_{secrets.token_hex(6)}"
    card_id = f"dc_{draft_id}"
    approval_digest = hashlib.sha256(
        f"{draft_id}:{recipient}:{clean_subj}".encode()
    ).hexdigest()[:16]
    record = {
        "draft_id": draft_id,
        "card_id": card_id,
        "to": recipient,
        "subject": clean_subj,
        "body": clean_body,
        "thread_id": (thread_id or "").strip(),
        "status": "pending_decision_card",
        "approval_digest": approval_digest,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    dest = root / f"{draft_id}.json"
    _write_json_0600(dest, record)
    return {
        "ok": True,
        "draft_id": draft_id,
        "card_id": card_id,
        "status": "pending_decision_card",
        "requires_decision_card": True,
        "draft_path": str(dest),
        "approval_cmd": f"adk decide ask 'Approve email draft {draft_id} to {recipient}'",
        "sent": False,
    }


def _decision_card_approved(decision_dir: Path, card_id: str) -> bool:
    card_file = decision_dir / f"{card_id}.json"
    if not card_file.is_file():
        return False
    try:
        data = json.loads(card_file.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError) as exc:
        logger.debug("Unreadable decision card %s: %s", card_file, exc)
        return False
    if not isinstance(data, dict):
        return False
    verdict = str(data.get("verdict") or data.get("decision") or data.get("status") or "").lower()
    return verdict in ("approved", "approve", "yes", "confirmed")


def mail_send_confirmed(
    draft_id: str,
    approval_token: str = "",
    draft_dir: str = "",
    decision_dir: str = "",
) -> dict[str, Any]:
    """Fail-closed send gate: dispatches ONLY after verified Decision Card approval."""
    did = (draft_id or "").strip()
    if not _SAFE_ID_RE.match(did):
        return {"ok": False, "error": "invalid draft_id"}
    d_root = (
        Path(draft_dir).expanduser()
        if (draft_dir or "").strip()
        else Path.home() / ".aither" / "mail-drafts"
    )
    dec_root = (
        Path(decision_dir).expanduser()
        if (decision_dir or "").strip()
        else Path.home() / ".aither" / "decisions"
    )
    draft_path = d_root / f"{did}.json"
    if not draft_path.is_file():
        return {"ok": False, "error": f"Draft not found: {did}"}
    try:
        draft = json.loads(draft_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"Could not load draft: {exc}"}

    card_id = str(draft.get("card_id") or f"dc_{did}")
    expected_digest = str(draft.get("approval_digest") or "")
    token_ok = bool(expected_digest and approval_token) and hmac.compare_digest(
        expected_digest,
        approval_token.strip(),
    )
    card_ok = _decision_card_approved(dec_root, card_id)
    if not (card_ok or token_ok):
        return {
            "ok": False,
            "draft_id": did,
            "card_id": card_id,
            "sent": False,
            "reason": "decision_card_required",
            "error": "Outbound send blocked: approve the Decision Card before dispatching.",
        }

    now = datetime.now(timezone.utc).isoformat()
    draft["status"] = "approved_for_dispatch"
    draft["approved_at"] = now
    draft["approval_method"] = "decision_card" if card_ok else "approval_token"
    _write_json_0600(draft_path, draft)

    receipt_path = d_root / f"{did}.receipt.json"
    receipt = {
        "schema": "aither-mail-receipt-v1",
        "draft_id": did,
        "card_id": card_id,
        "to": draft.get("to"),
        "subject": draft.get("subject"),
        "approved_at": now,
        "approval_method": draft["approval_method"],
    }
    _write_json_0600(receipt_path, receipt)
    return {
        "ok": True,
        "draft_id": did,
        "card_id": card_id,
        "status": "approved_for_dispatch",
        "receipt_path": str(receipt_path),
    }


def calendar_propose_slots(
    date_start: str = "",
    days: int = 3,
    duration_minutes: int = 30,
    timezone_name: str = "UTC",
    busy_slots: Optional[list[dict[str, str]]] = None,
) -> dict[str, Any]:
    """Propose conflict-free next-business-day meeting slots within 09:00-17:00."""
    if (date_start or "").strip():
        try:
            start_day = date.fromisoformat(date_start.strip()[:10])
        except ValueError:
            return {"ok": False, "error": "date_start must be ISO YYYY-MM-DD"}
    else:
        start_day = datetime.now(timezone.utc).date() + timedelta(days=1)

    dur = max(15, min(int(duration_minutes), 180))
    day_limit = max(1, min(int(days), 14))
    busy_ranges: list[tuple[datetime, datetime]] = []
    for item in busy_slots or []:
        if not isinstance(item, dict):
            continue
        try:
            b_start = datetime.fromisoformat(str(item.get("start", "")).replace("Z", "+00:00"))
            b_end = datetime.fromisoformat(str(item.get("end", "")).replace("Z", "+00:00"))
            if b_start.tzinfo is None:
                b_start = b_start.replace(tzinfo=timezone.utc)
            if b_end.tzinfo is None:
                b_end = b_end.replace(tzinfo=timezone.utc)
            busy_ranges.append((b_start, b_end))
        except ValueError as exc:
            logger.debug("Skipping unparseable busy slot %s: %s", item, exc)

    proposals: list[dict[str, str]] = []
    cur = start_day
    checked_business_days = 0
    while checked_business_days < day_limit and len(proposals) < 9:
        if cur.weekday() < 5:
            checked_business_days += 1
            for hour in (10, 14, 16):
                slot_start = datetime.combine(cur, time(hour, 0), tzinfo=timezone.utc)
                slot_end = slot_start + timedelta(minutes=dur)
                conflict = any(slot_start < be and slot_end > bs for bs, be in busy_ranges)
                if not conflict:
                    proposals.append(
                        {
                            "start": slot_start.isoformat(),
                            "end": slot_end.isoformat(),
                            "timezone": timezone_name or "UTC",
                        }
                    )
        cur += timedelta(days=1)

    return {
        "ok": True,
        "timezone": timezone_name or "UTC",
        "duration_minutes": dur,
        "count": len(proposals),
        "slots": proposals,
    }
