"""Decision-Card-gated CRM tools for SalesCompel & sovereign local CRM ledgers.

Supports both:
1. Sovereign local 0600 JSON ledger fallback (zero credentials required).
2. Live SalesCompel REST sync (API v65.0 `/services/data/v65.0/sobjects/Opportunity`)
   whenever `SALESCOMPEL_ACCESS_TOKEN` or an explicit `access_token` is present,
   with strict fail-closed Decision Card write gating and zero secret leaks.
"""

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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)
VALID_STAGES = ("lead", "qualified", "proposal", "negotiation", "closed_won", "closed_lost")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DEFAULT_SALESCOMPEL_URL = "https://127.0.0.1:8088"
DEFAULT_SALESCOMPEL_API_VERSION = "v65.0"

_CANONICAL_TO_SF_STAGE: dict[str, str] = {
    "lead": "Prospecting",
    "qualified": "Qualification",
    "proposal": "Proposal/Price Quote",
    "negotiation": "Negotiation/Review",
    "closed_won": "Closed Won",
    "closed_lost": "Closed Lost",
}

_SF_TO_CANONICAL_STAGE: dict[str, str] = {
    "lead": "lead",
    "prospecting": "lead",
    "new": "lead",
    "qualified": "qualified",
    "qualification": "qualified",
    "discovery": "qualified",
    "proposal": "proposal",
    "proposal/price quote": "proposal",
    "value proposition": "proposal",
    "negotiation": "negotiation",
    "negotiation/review": "negotiation",
    "in engineering review": "negotiation",
    "closed_won": "closed_won",
    "closed won": "closed_won",
    "closedwon": "closed_won",
    "closed-won": "closed_won",
    "delivery verified": "closed_won",
    "closed_lost": "closed_lost",
    "closed lost": "closed_lost",
    "closedlost": "closed_lost",
    "closed-lost": "closed_lost",
}


def _normalize_stage(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    if cleaned in _SF_TO_CANONICAL_STAGE:
        return _SF_TO_CANONICAL_STAGE[cleaned]
    underscored = re.sub(r"[\s-]+", "_", cleaned)
    return underscored if underscored in VALID_STAGES else "lead"


def _to_salescompel_stage(stage: str) -> str:
    return _CANONICAL_TO_SF_STAGE.get((stage or "").strip().lower(), "Prospecting")


def _resolve_base_url(base_url: str = "") -> str:
    raw = (
        base_url
        or os.environ.get("SALESCOMPEL_URL")
        or os.environ.get("SALESCOMPEL_BASE_URL")
        or DEFAULT_SALESCOMPEL_URL
    ).strip()
    return raw.rstrip("/")


def _resolve_api_version(api_version: str = "") -> str:
    ver = (api_version or os.environ.get("SALESCOMPEL_API_VERSION") or DEFAULT_SALESCOMPEL_API_VERSION).strip()
    return re.sub(r"[^A-Za-z0-9._-]", "", ver) or DEFAULT_SALESCOMPEL_API_VERSION


def _resolve_access_token(access_token: str = "") -> str:
    return (
        access_token
        or os.environ.get("SALESCOMPEL_ACCESS_TOKEN")
        or os.environ.get("SALESCOMPEL_BEARER_TOKEN")
        or ""
    ).strip()


def _redact_secret(text: str, token: str = "") -> str:
    out = str(text or "")
    if token:
        out = out.replace(token, "[REDACTED]")
    out = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", out)
    return out[:300]


def _ssl_context_for(url: str) -> ssl.SSLContext | None:
    if not url.lower().startswith("https://"):
        return None
    parsed = urllib.parse.urlparse(url)
    ctx = ssl.create_default_context()
    if (parsed.hostname or "").lower() in ("127.0.0.1", "localhost", "::1"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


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
    url = _resolve_base_url(base_url)
    ctx = _ssl_context_for(url)
    req = urllib.request.Request(url, headers={"User-Agent": "awpack-salescompel/0.2.0"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=2.0) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0


def _salescompel_rest_json(
    method: str,
    path: str,
    *,
    base_url: str = "",
    api_version: str = "",
    access_token: str = "",
    body: dict[str, Any] | None = None,
    timeout: float = 8.0,
) -> tuple[int, Any]:
    """Send an authenticated REST request to SalesCompel `/services/data/{version}{path}`."""
    url = f"{_resolve_base_url(base_url)}/services/data/{_resolve_api_version(api_version)}{path}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("https", "http") or not parsed.hostname:
        raise ValueError("Invalid SalesCompel base URL")
    if parsed.scheme.lower() == "http" and (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Non-loopback SalesCompel URL must use https://")

    headers = {
        "Accept": "application/json",
        "User-Agent": "awpack-salescompel/0.2.0",
        "Authorization": f"Bearer {access_token}",
    }
    data_bytes: bytes | None = None
    if body is not None:
        data_bytes = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
    ctx = _ssl_context_for(url)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed_body = json.loads(raw) if raw.strip() else {}
            except ValueError:
                parsed_body = {"raw": _redact_secret(raw, access_token)}
            return int(resp.status), parsed_body
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed_err = json.loads(raw) if raw.strip() else {}
        except ValueError:
            parsed_err = {"error": _redact_secret(raw, access_token)}
        return int(exc.code), parsed_err


def _record_to_deal(rec: dict[str, Any]) -> dict[str, Any]:
    opp_id = str(rec.get("Id") or rec.get("id") or rec.get("deal_id") or "").strip()
    name = str(rec.get("Name") or rec.get("title") or rec.get("name") or f"Opportunity {opp_id}").strip()
    account = rec.get("Account") if isinstance(rec.get("Account"), dict) else {}
    company = str(account.get("Name") or rec.get("AccountName") or rec.get("company") or name).strip()
    stage = _normalize_stage(str(rec.get("StageName") or rec.get("stage") or "lead"))
    try:
        amount = round(float(rec.get("Amount") if rec.get("Amount") is not None else (rec.get("est_value_usd") or 0.0)), 2)
    except (TypeError, ValueError):
        amount = 0.0
    return {
        "deal_id": opp_id or f"opp_{secrets.token_hex(4)}",
        "salescompel_opportunity_id": opp_id,
        "company": company,
        "title": name,
        "stage": stage,
        "est_value_usd": amount,
        "notes": str(rec.get("Description") or rec.get("notes") or "").strip()[:500],
        "source": "salescompel_live",
    }


def _fetch_live_opportunities(
    *,
    base_url: str = "",
    api_version: str = "",
    access_token: str = "",
) -> tuple[list[dict[str, Any]] | None, str]:
    """Fetch live Opportunities from SalesCompel v65.0 REST API with zero secret leaks."""
    try:
        status, data = _salescompel_rest_json(
            "GET",
            "/sobjects/Opportunity",
            base_url=base_url,
            api_version=api_version,
            access_token=access_token,
        )
        records: list[dict[str, Any]] | None = None
        if status == 200:
            if isinstance(data, list):
                records = [r for r in data if isinstance(r, dict)]
            elif isinstance(data, dict):
                if isinstance(data.get("records"), list):
                    records = [r for r in data["records"] if isinstance(r, dict)]
                elif isinstance(data.get("opportunities"), list):
                    records = [r for r in data["opportunities"] if isinstance(r, dict)]
                elif isinstance(data.get("recentItems"), list):
                    records = [r for r in data["recentItems"] if isinstance(r, dict)]

        if records is None and status in (200, 404, 405):
            soql = urllib.parse.quote(
                "SELECT Id, Name, StageName, Amount, CloseDate, Description FROM Opportunity LIMIT 200"
            )
            q_status, q_data = _salescompel_rest_json(
                "GET",
                f"/query?q={soql}",
                base_url=base_url,
                api_version=api_version,
                access_token=access_token,
            )
            if q_status == 200 and isinstance(q_data, dict) and isinstance(q_data.get("records"), list):
                records = [r for r in q_data["records"] if isinstance(r, dict)]
            elif q_status != 200:
                return None, _redact_secret(f"SalesCompel Opportunity query failed (HTTP {q_status})", access_token)

        if records is None:
            return None, _redact_secret(f"SalesCompel Opportunity fetch failed (HTTP {status})", access_token)

        return [_record_to_deal(r) for r in records], ""
    except Exception as exc:
        return None, _redact_secret(f"SalesCompel REST sync failed: {exc}", access_token)


def _upsert_live_opportunity(
    deal: dict[str, Any],
    *,
    base_url: str = "",
    api_version: str = "",
    access_token: str = "",
) -> tuple[str | None, str]:
    """Create or PATCH a live SalesCompel Opportunity via `/services/data/v65.0/sobjects/Opportunity`."""
    opp_id = str(deal.get("salescompel_opportunity_id") or "").strip()
    close_date = (datetime.now(timezone.utc) + timedelta(days=30)).strftime("%Y-%m-%d")
    desc_parts = [
        f"Contact: {deal.get('contact_name', '')} <{deal.get('contact_email', '')}>".strip(),
    ]
    if deal.get("notes"):
        desc_parts.append(str(deal["notes"]))
    payload: dict[str, Any] = {
        "Name": str(deal.get("company") or deal.get("title") or "Untitled Opportunity")[:200],
        "StageName": _to_salescompel_stage(str(deal.get("stage") or "qualified")),
        "Amount": round(float(deal.get("est_value_usd") or 0.0), 2),
        "Description": "\n".join(p for p in desc_parts if p)[:4000],
    }
    try:
        if opp_id:
            safe_opp = urllib.parse.quote(re.sub(r"[^A-Za-z0-9._-]", "", opp_id))
            status, _data = _salescompel_rest_json(
                "PATCH",
                f"/sobjects/Opportunity/{safe_opp}",
                base_url=base_url,
                api_version=api_version,
                access_token=access_token,
                body=payload,
            )
            if status in (200, 201, 204):
                return opp_id, ""
            return None, _redact_secret(f"SalesCompel Opportunity PATCH failed (HTTP {status})", access_token)

        payload["CloseDate"] = close_date
        status, data = _salescompel_rest_json(
            "POST",
            "/sobjects/Opportunity",
            base_url=base_url,
            api_version=api_version,
            access_token=access_token,
            body=payload,
        )
        if status in (200, 201):
            created_id = ""
            if isinstance(data, dict):
                created_id = str(data.get("id") or data.get("Id") or "").strip()
            return created_id or str(deal.get("deal_id") or ""), ""
        return None, _redact_secret(f"SalesCompel Opportunity POST failed (HTTP {status})", access_token)
    except Exception as exc:
        return None, _redact_secret(f"SalesCompel Opportunity upsert failed: {exc}", access_token)


def _advance_live_opportunity(
    opp_id: str,
    new_stage: str,
    reason: str = "",
    *,
    base_url: str = "",
    api_version: str = "",
    access_token: str = "",
) -> tuple[bool, str]:
    safe_opp = urllib.parse.quote(re.sub(r"[^A-Za-z0-9._-]", "", (opp_id or "").strip()))
    if not safe_opp:
        return False, "Missing SalesCompel Opportunity ID"
    body: dict[str, Any] = {"StageName": _to_salescompel_stage(new_stage)}
    if (reason or "").strip():
        body["Description"] = f"Stage advanced to {new_stage}: {reason.strip()}"[:4000]
    try:
        status, _data = _salescompel_rest_json(
            "PATCH",
            f"/sobjects/Opportunity/{safe_opp}",
            base_url=base_url,
            api_version=api_version,
            access_token=access_token,
            body=body,
        )
        if status in (200, 201, 204):
            return True, ""
        return False, _redact_secret(f"SalesCompel Opportunity PATCH failed (HTTP {status})", access_token)
    except Exception as exc:
        return False, _redact_secret(f"SalesCompel Opportunity advance failed: {exc}", access_token)


def crm_pipeline_summary(
    stage: str = "",
    base_url: str = "",
    ledger_path: str = "",
    access_token: str = "",
    api_version: str = "",
) -> dict[str, Any]:
    """Summarize CRM pipeline by stage and total USD value (live SalesCompel REST + 0600 ledger fallback)."""
    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    local_deals = [d for d in ledger.get("deals", []) if isinstance(d, dict)]

    token = _resolve_access_token(access_token)
    sync_mode = "local"
    live_synced = False
    live_sync_error = ""
    deals = list(local_deals)

    if token:
        live_deals, live_sync_error = _fetch_live_opportunities(
            base_url=base_url,
            api_version=api_version,
            access_token=token,
        )
        if live_deals is not None:
            sync_mode = "live"
            live_synced = True
            seen_ids = {
                str(d.get("salescompel_opportunity_id") or d.get("deal_id") or "")
                for d in live_deals
            }
            merged = list(live_deals)
            for ld in local_deals:
                ld_key = str(ld.get("salescompel_opportunity_id") or ld.get("deal_id") or "")
                if ld_key and ld_key not in seen_ids:
                    merged.append(ld)
            deals = merged
        else:
            sync_mode = "local_fallback"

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

    out: dict[str, Any] = {
        "ok": True,
        "salescompel_http_status": 200 if live_synced else _probe_salescompel_http(base_url),
        "sync_mode": sync_mode,
        "live_synced": live_synced,
        "ledger_path": str(path),
        "deal_count": len(deals),
        "total_value_usd": round(total_usd, 2),
        "by_stage": by_stage,
        "deals": deals,
    }
    if live_sync_error:
        out["live_sync_error"] = live_sync_error
    return out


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
    base_url: str = "",
    access_token: str = "",
    api_version: str = "",
) -> dict[str, Any]:
    """Upsert a CRM lead behind a fail-closed Decision Card write gate (0600 ledger + live REST sync)."""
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

    live_synced = False
    live_sync_error = ""
    token = _resolve_access_token(access_token)
    if token:
        opp_id, live_sync_error = _upsert_live_opportunity(
            deal,
            base_url=base_url,
            api_version=api_version,
            access_token=token,
        )
        if opp_id:
            deal["salescompel_opportunity_id"] = opp_id
            live_synced = True

    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": action,
        "mutated": True,
        "deal": deal,
        "live_synced": live_synced,
        "ledger_path": str(path),
    }
    if deal.get("salescompel_opportunity_id"):
        out["salescompel_opportunity_id"] = deal["salescompel_opportunity_id"]
    if live_sync_error:
        out["live_sync_error"] = live_sync_error
    return out


def crm_deal_advance(
    deal_id: str,
    new_stage: str,
    reason: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    ledger_path: str = "",
    base_url: str = "",
    access_token: str = "",
    api_version: str = "",
) -> dict[str, Any]:
    """Advance an existing CRM deal to a new canonical stage behind a Decision Card gate (+ live REST sync)."""
    did = (deal_id or "").strip()
    target_stage = (new_stage or "").strip().lower()
    if target_stage not in VALID_STAGES:
        return {"ok": False, "error": f"new_stage must be one of {', '.join(VALID_STAGES)}"}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    deal = next(
        (
            d
            for d in ledger.get("deals", [])
            if isinstance(d, dict)
            and (d.get("deal_id") == did or d.get("salescompel_opportunity_id") == did)
        ),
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

    live_synced = False
    live_sync_error = ""
    token = _resolve_access_token(access_token)
    if token:
        target_opp_id = str(deal.get("salescompel_opportunity_id") or did)
        live_synced, live_sync_error = _advance_live_opportunity(
            target_opp_id,
            target_stage,
            reason=reason,
            base_url=base_url,
            api_version=api_version,
            access_token=token,
        )

    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": "advanced",
        "mutated": True,
        "deal_id": did,
        "previous_stage": prev_stage,
        "new_stage": target_stage,
        "live_synced": live_synced,
        "ledger_path": str(path),
    }
    if deal.get("salescompel_opportunity_id"):
        out["salescompel_opportunity_id"] = deal["salescompel_opportunity_id"]
    if live_sync_error:
        out["live_sync_error"] = live_sync_error
    return out
