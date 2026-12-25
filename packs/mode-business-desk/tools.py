"""Mode orchestration tools for Business Desk (`mode-business-desk`)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

COMPOSED_PACKS = (
    "openaw",
    "smb-ops-desk",
    "smb-lead-response",
    "smb-order-intake",
    "smb-invoicing",
    "smb-customer-followup",
    "salescompel",
    "zeroauthy",
    "aither-mail-calendar",
    "aither-brain-mcp",
    "secure-mcp",
)


def _find_packs_dirs(packs_root: str = "") -> list[Path]:
    dirs: list[Path] = []
    if (packs_root or "").strip():
        dirs.append(Path(packs_root).expanduser())
    dirs.append(Path(__file__).resolve().parent.parent)
    dirs.append(Path.home() / ".aither" / "packs")
    return [d for d in dirs if d.is_dir()]


def business_desk_status(packs_root: str = "") -> dict[str, Any]:
    """Audit availability of all composed Business Desk packs and Decision Card guardrails."""
    search_dirs = _find_packs_dirs(packs_root)
    pack_states: dict[str, bool] = {}
    for pid in COMPOSED_PACKS:
        pack_states[pid] = any((d / pid).is_dir() for d in search_dirs)
    missing = [pid for pid, present in pack_states.items() if not present]
    return {
        "ok": len(missing) == 0,
        "mode": "business-desk",
        "composed_count": len(COMPOSED_PACKS),
        "present_count": len(COMPOSED_PACKS) - len(missing),
        "missing_packs": missing,
        "packs": pack_states,
        "enable_command": "adk pack enable mode-business-desk",
        "awsh_command": "awsh mode use business-desk",
    }


def business_desk_morning_brief(
    workspace_slug: str = "aitherium-sales",
    ledger_path: str = "",
    draft_dir: str = "",
) -> dict[str, Any]:
    """Aggregate open CRM deals and pending email drafts into a local zero-egress morning brief."""
    crm_path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "crm" / "salescompel_ledger.json"
    )
    mail_dir = (
        Path(draft_dir).expanduser()
        if (draft_dir or "").strip()
        else Path.home() / ".aither" / "mail-drafts"
    )
    deals: list[dict[str, Any]] = []
    pending_crm_cards = 0
    if crm_path.is_file():
        try:
            data = json.loads(crm_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(data, dict):
                deals = [d for d in data.get("deals", []) if isinstance(d, dict)]
                pending_crm_cards = len(data.get("pending_cards") or [])
        except (OSError, ValueError) as exc:
            logger.debug("Could not read CRM ledger %s: %s", crm_path, exc)

    pending_drafts: list[dict[str, Any]] = []
    if mail_dir.is_dir():
        for p in sorted(mail_dir.glob("draft_*.json")):
            if p.name.endswith(".receipt.json"):
                continue
            try:
                rec = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(rec, dict) and rec.get("status") == "pending_decision_card":
                    pending_drafts.append(
                        {
                            "draft_id": rec.get("draft_id"),
                            "to": rec.get("to"),
                            "subject": rec.get("subject"),
                            "card_id": rec.get("card_id"),
                        }
                    )
            except (OSError, ValueError) as exc:
                logger.debug("Could not read mail draft %s: %s", p, exc)

    open_value = sum(
        float(d.get("est_value_usd") or 0.0)
        for d in deals
        if str(d.get("stage", "")).lower() not in ("closed_won", "closed_lost")
    )
    return {
        "ok": True,
        "mode": "business-desk",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workspace_url": f"https://www.openaw.org/#p={workspace_slug.strip() or 'aitherium-sales'}",
        "open_deal_count": len(deals),
        "open_pipeline_usd": round(open_value, 2),
        "pending_crm_decision_cards": pending_crm_cards,
        "pending_mail_drafts": pending_drafts,
        "cloud_egress_bytes": 0,
    }


def business_desk_workflow_plan(
    task: str,
    require_approvals: bool = True,
) -> dict[str, Any]:
    """Map a business task to Business Desk packs and Decision Card approval gates."""
    clean = (task or "").strip()
    if len(clean) < 3:
        return {"ok": False, "error": "task description must be at least 3 characters"}
    lower = clean.lower()
    steps: list[dict[str, Any]] = [
        {"step": 1, "pack": "aither-brain-mcp", "tool": "brain_search", "gate": "read_only"}
    ]
    if any(k in lower for k in ("lead", "crm", "deal", "client", "sales", "quote")):
        steps.append(
            {
                "step": len(steps) + 1,
                "pack": "salescompel",
                "tool": "crm_lead_upsert",
                "gate": "decision_card" if require_approvals else "operator",
            }
        )
    if any(k in lower for k in ("invoice", "receipt", "bill", "payment")):
        steps.append(
            {
                "step": len(steps) + 1,
                "pack": "smb-invoicing",
                "tool": "smb_invoicing_triage",
                "gate": "decision_card",
            }
        )
    if any(k in lower for k in ("email", "reply", "follow", "meet", "calendar", "schedule")):
        steps.append(
            {
                "step": len(steps) + 1,
                "pack": "aither-mail-calendar",
                "tool": "calendar_propose_slots -> mail_draft_reply -> mail_send_confirmed",
                "gate": "decision_card",
            }
        )
    steps.append(
        {
            "step": len(steps) + 1,
            "pack": "openaw",
            "tool": "openaw_post",
            "gate": "workspace_audit",
        }
    )
    return {
        "ok": True,
        "mode": "business-desk",
        "task": clean,
        "require_approvals": bool(require_approvals),
        "steps": steps,
    }
