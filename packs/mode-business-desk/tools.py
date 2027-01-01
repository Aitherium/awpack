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
    "servidora",
    "sophidora",
    "greetwell",
    "datawell",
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
    servidora_ledger_path: str = "",
    sophidora_ledger_path: str = "",
    greetwell_ledger_path: str = "",
    datawell_ledger_path: str = "",
) -> dict[str, Any]:
    """Aggregate CRM, ITSM, wiki, support, lakehouse, and mail drafts locally."""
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
    srv_path = (
        Path(servidora_ledger_path).expanduser()
        if (servidora_ledger_path or "").strip()
        else Path.home() / ".aither" / "servidora" / "servidora_ledger.json"
    )
    sop_path = (
        Path(sophidora_ledger_path).expanduser()
        if (sophidora_ledger_path or "").strip()
        else Path.home() / ".aither" / "sophidora" / "sophidora_wiki.json"
    )
    gw_path = (
        Path(greetwell_ledger_path).expanduser()
        if (greetwell_ledger_path or "").strip()
        else Path.home() / ".aither" / "greetwell" / "greetwell_inbox.json"
    )
    dw_path = (
        Path(datawell_ledger_path).expanduser()
        if (datawell_ledger_path or "").strip()
        else Path.home() / ".aither" / "datawell" / "datawell_ledger.json"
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

    open_incidents = 0
    pending_servidora_cards = 0
    if srv_path.is_file():
        try:
            srv_data = json.loads(srv_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(srv_data, dict):
                open_incidents = sum(
                    1
                    for r in srv_data.get("records", [])
                    if isinstance(r, dict)
                    and str(r.get("state", "")).lower() not in ("resolved", "closed", "cancelled")
                )
                pending_servidora_cards = len(srv_data.get("pending_cards") or [])
        except (OSError, ValueError) as exc:
            logger.debug("Could not read Servidora ledger %s: %s", srv_path, exc)

    wiki_articles = 0
    pending_sophidora_cards = 0
    if sop_path.is_file():
        try:
            sop_data = json.loads(sop_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(sop_data, dict):
                wiki_articles = sum(1 for p in sop_data.get("pages", []) if isinstance(p, dict))
                pending_sophidora_cards = len(sop_data.get("pending_cards") or [])
        except (OSError, ValueError) as exc:
            logger.debug("Could not read Sophidora ledger %s: %s", sop_path, exc)

    open_support_conversations = 0
    pending_greetwell_cards = 0
    if gw_path.is_file():
        try:
            gw_data = json.loads(gw_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(gw_data, dict):
                open_support_conversations = sum(
                    1
                    for c in gw_data.get("conversations", [])
                    if isinstance(c, dict) and str(c.get("state", "open")).lower() != "closed"
                )
                pending_greetwell_cards = len(gw_data.get("pending_cards") or [])
        except (OSError, ValueError) as exc:
            logger.debug("Could not read Greetwell ledger %s: %s", gw_path, exc)

    lakehouse_sync_count = 0
    pending_datawell_cards = 0
    if dw_path.is_file():
        try:
            dw_data = json.loads(dw_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(dw_data, dict):
                lakehouse_sync_count = sum(
                    1 for s in dw_data.get("sync_receipts", []) if isinstance(s, dict)
                )
                pending_datawell_cards = len(dw_data.get("pending_cards") or [])
        except (OSError, ValueError) as exc:
            logger.debug("Could not read DataWell ledger %s: %s", dw_path, exc)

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
        "open_incident_count": open_incidents,
        "pending_servidora_decision_cards": pending_servidora_cards,
        "wiki_article_count": wiki_articles,
        "pending_sophidora_decision_cards": pending_sophidora_cards,
        "open_support_conversation_count": open_support_conversations,
        "pending_greetwell_decision_cards": pending_greetwell_cards,
        "lakehouse_sync_count": lakehouse_sync_count,
        "pending_datawell_decision_cards": pending_datawell_cards,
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
    itsm_keywords = (
        "incident",
        "ticket",
        "itsm",
        "sla",
        "problem",
        "catalog",
        "cmdb",
        "servidora",
        "outage",
    )
    if any(k in lower for k in itsm_keywords):
        steps.append(
            {
                "step": len(steps) + 1,
                "pack": "servidora",
                "tool": "servidora_table_upsert",
                "gate": "decision_card" if require_approvals else "operator",
            }
        )
    wiki_keywords = (
        "wiki",
        "runbook",
        "kb",
        "knowledge",
        "article",
        "postmortem",
        "confluence",
        "sophidora",
    )
    if any(k in lower for k in wiki_keywords):
        steps.append(
            {
                "step": len(steps) + 1,
                "pack": "sophidora",
                "tool": "sophidora_article_upsert",
                "gate": "decision_card" if require_approvals else "operator",
            }
        )
    support_keywords = (
        "support",
        "inbox",
        "intercom",
        "greetwell",
        "help center",
        "widget",
        "customer chat",
    )
    if any(k in lower for k in support_keywords):
        steps.append(
            {
                "step": len(steps) + 1,
                "pack": "greetwell",
                "tool": "greetwell_reply_conversation",
                "gate": "decision_card" if require_approvals else "operator",
            }
        )
    lakehouse_keywords = (
        "lakehouse",
        "sql",
        "databricks",
        "datawell",
        "unity catalog",
        "notebook",
        "mlflow",
        "analytics",
    )
    if any(k in lower for k in lakehouse_keywords):
        steps.append(
            {
                "step": len(steps) + 1,
                "pack": "datawell",
                "tool": "datawell_sql_query",
                "gate": "read_only" if not require_approvals else "decision_card",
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
