"""Headless GTM Infrastructure tools for openAW (/api/projects/<slug>/gtm/*)."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

DEFAULT_BASE_URL = "https://www.openaw.org"
_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_USER_AGENT = "aither-gtm-infra/0.1.0"


def _resolve_auth(
    base_url: str = "",
    token_file: str = "",
) -> tuple[str, str]:
    """Resolve openAW base URL and Bearer token from env or ~/.aither/auth.json."""
    url = (base_url or os.environ.get("OPENAW_BASE_URL") or DEFAULT_BASE_URL).strip().rstrip("/")
    tok = (os.environ.get("OPENAW_TOKEN") or "").strip()
    if tok:
        return url, tok

    auth_path = Path(token_file).expanduser() if token_file else (
        Path.home() / ".aither" / "auth.json"
    )
    if auth_path.is_file():
        try:
            doc = json.loads(auth_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                active = str(doc.get("active_profile") or "default")
                profiles = doc.get("profiles") or {}
                prof = profiles.get(active) if isinstance(profiles, dict) else None
                if isinstance(prof, dict) and prof.get("access_token"):
                    return url, str(prof["access_token"]).strip()
                if doc.get("access_token"):
                    return url, str(doc["access_token"]).strip()
        except (OSError, ValueError):
            pass
    return url, ""


def _validate_slug(slug: str, label: str = "project") -> Optional[str]:
    clean = (slug or "").strip()
    if not _SLUG_RE.match(clean):
        return f"invalid {label} slug '{clean}'"
    return None


def _api_request(
    method: str,
    path: str,
    *,
    payload: Optional[dict[str, Any]] = None,
    params: Optional[dict[str, Any]] = None,
    base_url: str = "",
    token_file: str = "",
    timeout: float = 12.0,
) -> dict[str, Any]:
    url_base, tok = _resolve_auth(base_url=base_url, token_file=token_file)
    if not url_base.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        return {"ok": False, "error": "base_url must use https:// or loopback http://"}
    if not tok:
        return {
            "ok": False,
            "error": "auth_required",
            "message": "Run `adk login` or set OPENAW_TOKEN to call Headless GTM.",
        }
    full = f"{url_base}{path}"
    if params:
        clean_params = {k: str(v) for k, v in params.items() if v is not None and str(v) != ""}
        if clean_params:
            full = f"{full}?{urllib.parse.urlencode(clean_params)}"

    headers = {
        "Authorization": f"Bearer {tok}",
        "Accept": "application/json",
        "User-Agent": _USER_AGENT,
    }
    data_bytes = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data_bytes = json.dumps(payload).encode("utf-8")

    req = urllib.request.Request(full, data=data_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {"ok": True, "http_status": resp.status}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                parsed.setdefault("ok", False)
                parsed.setdefault("http_status", exc.code)
                return parsed
        except ValueError:
            pass
        return {"ok": False, "http_status": exc.code, "error": body[:300] or str(exc)}
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {"ok": False, "error": f"request_failed: {exc}"}


def gtm_overview(project: str, base_url: str = "") -> dict[str, Any]:
    """Fetch a Space's Headless GTM snapshot (companies, ARR, contacts, tickets, schemas)."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    return _api_request("GET", f"/api/projects/{project}/gtm/overview", base_url=base_url)


def gtm_list_companies(
    project: str,
    stage: str = "",
    q: str = "",
    limit: int = 100,
    base_url: str = "",
) -> dict[str, Any]:
    """List companies/accounts in a Space's Headless GTM customer graph."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    return _api_request(
        "GET",
        f"/api/projects/{project}/gtm/companies",
        params={"stage": stage, "q": q, "limit": limit},
        base_url=base_url,
    )


def gtm_upsert_company(
    project: str,
    name: str,
    domain: str = "",
    industry: str = "",
    arr_usd: float = 0.0,
    stage: str = "prospect",
    tags: Optional[list[str]] = None,
    properties: Optional[dict[str, Any]] = None,
    base_url: str = "",
) -> dict[str, Any]:
    """Create or update a company (deduped by domain) and execute matching GTM workflows."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    body: dict[str, Any] = {
        "name": name,
        "domain": domain,
        "industry": industry,
        "arr_usd": arr_usd,
        "stage": stage,
        "tags": list(tags or []),
        "properties": dict(properties or {}),
    }
    return _api_request(
        "POST",
        f"/api/projects/{project}/gtm/companies",
        payload=body,
        base_url=base_url,
    )


def gtm_list_contacts(
    project: str,
    lifecycle_stage: str = "",
    company_id: str = "",
    q: str = "",
    limit: int = 100,
    base_url: str = "",
) -> dict[str, Any]:
    """List leads and contacts in a Space's Headless GTM customer graph."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    return _api_request(
        "GET",
        f"/api/projects/{project}/gtm/contacts",
        params={
            "lifecycle_stage": lifecycle_stage,
            "company_id": company_id,
            "q": q,
            "limit": limit,
        },
        base_url=base_url,
    )


def gtm_upsert_contact(
    project: str,
    email: str,
    full_name: str = "",
    title: str = "",
    company_id: str = "",
    lifecycle_stage: str = "lead",
    lead_score: int = 0,
    source: str = "agent",
    tags: Optional[list[str]] = None,
    properties: Optional[dict[str, Any]] = None,
    base_url: str = "",
) -> dict[str, Any]:
    """Create or upsert a contact by email and fire matching GTM workflows."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    body: dict[str, Any] = {
        "email": email,
        "full_name": full_name,
        "title": title,
        "lifecycle_stage": lifecycle_stage,
        "lead_score": lead_score,
        "source": source,
        "tags": list(tags or []),
        "properties": dict(properties or {}),
    }
    if company_id:
        body["company_id"] = company_id
    return _api_request(
        "POST",
        f"/api/projects/{project}/gtm/contacts",
        payload=body,
        base_url=base_url,
    )


def gtm_create_ticket(
    project: str,
    subject: str,
    body: str = "",
    priority: str = "normal",
    company_id: str = "",
    contact_id: str = "",
    deal_id: str = "",
    tags: Optional[list[str]] = None,
    base_url: str = "",
) -> dict[str, Any]:
    """Open a service/ops ticket linked to a company, contact, or deal."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    payload: dict[str, Any] = {
        "subject": subject,
        "body": body,
        "priority": priority,
        "tags": list(tags or []),
    }
    if company_id:
        payload["company_id"] = company_id
    if contact_id:
        payload["contact_id"] = contact_id
    if deal_id:
        payload["deal_id"] = deal_id
    return _api_request(
        "POST",
        f"/api/projects/{project}/gtm/tickets",
        payload=payload,
        base_url=base_url,
    )


def gtm_define_object_schema(
    project: str,
    slug: str,
    fields: list[dict[str, Any]],
    label: str = "",
    plural_label: str = "",
    description: str = "",
    base_url: str = "",
) -> dict[str, Any]:
    """Define or update a typed Custom Object schema for a Space (lead-only)."""
    for val, name in ((project, "project"), (slug, "schema")):
        err = _validate_slug(val, label=name)
        if err:
            return {"ok": False, "error": err}
    payload = {
        "slug": slug.lower(),
        "label": label or slug,
        "plural_label": plural_label or f"{label or slug}s",
        "description": description,
        "fields": fields,
    }
    return _api_request(
        "POST",
        f"/api/projects/{project}/gtm/schemas",
        payload=payload,
        base_url=base_url,
    )


def gtm_upsert_record(
    project: str,
    schema_slug: str,
    title: str,
    data: dict[str, Any],
    external_id: str = "",
    company_id: str = "",
    contact_id: str = "",
    deal_id: str = "",
    base_url: str = "",
) -> dict[str, Any]:
    """Create or upsert a schema-validated Custom Object record."""
    for val, name in ((project, "project"), (schema_slug, "schema")):
        err = _validate_slug(val, label=name)
        if err:
            return {"ok": False, "error": err}
    payload: dict[str, Any] = {"title": title, "data": data}
    if external_id:
        payload["external_id"] = external_id
    if company_id:
        payload["company_id"] = company_id
    if contact_id:
        payload["contact_id"] = contact_id
    if deal_id:
        payload["deal_id"] = deal_id
    return _api_request(
        "POST",
        f"/api/projects/{project}/gtm/objects/{schema_slug}/records",
        payload=payload,
        base_url=base_url,
    )


def gtm_list_records(
    project: str,
    schema_slug: str,
    limit: int = 100,
    base_url: str = "",
) -> dict[str, Any]:
    """List records for a builder-defined Custom Object schema."""
    for val, name in ((project, "project"), (schema_slug, "schema")):
        err = _validate_slug(val, label=name)
        if err:
            return {"ok": False, "error": err}
    return _api_request(
        "GET",
        f"/api/projects/{project}/gtm/objects/{schema_slug}/records",
        params={"limit": limit},
        base_url=base_url,
    )


def gtm_log_activity(
    project: str,
    entity_type: str,
    entity_id: str,
    summary: str,
    kind: str = "agent_action",
    metadata: Optional[dict[str, Any]] = None,
    base_url: str = "",
) -> dict[str, Any]:
    """Append an audit-logged event to a customer/entity timeline."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    payload = {
        "entity_type": entity_type,
        "entity_id": entity_id,
        "kind": kind,
        "summary": summary,
        "metadata": dict(metadata or {}),
    }
    return _api_request(
        "POST",
        f"/api/projects/{project}/gtm/activities",
        payload=payload,
        base_url=base_url,
    )


def gtm_create_workflow(
    project: str,
    name: str,
    trigger_event: str,
    actions: list[dict[str, Any]],
    conditions: Optional[list[dict[str, Any]]] = None,
    description: str = "",
    webhook_secret: str = "",
    decision_card_approved: bool = False,
    base_url: str = "",
) -> dict[str, Any]:
    """Register an event-driven GTM workflow; gates external webhooks via Decision Card."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    has_webhook = any(
        isinstance(a, dict) and str(a.get("type") or "").lower() == "emit_webhook"
        for a in (actions or [])
    )
    if has_webhook and not decision_card_approved:
        return {
            "ok": False,
            "status": "decision_card_required",
            "message": (
                "Registering an outbound emit_webhook GTM workflow requires explicit "
                "Decision Card approval (decision_card_approved=True)."
            ),
        }
    payload: dict[str, Any] = {
        "name": name,
        "description": description,
        "trigger_event": trigger_event,
        "conditions": list(conditions or []),
        "actions": list(actions or []),
    }
    if webhook_secret:
        payload["webhook_secret"] = webhook_secret
    return _api_request(
        "POST",
        f"/api/projects/{project}/gtm/workflows",
        payload=payload,
        base_url=base_url,
    )


def gtm_list_workflow_runs(
    project: str,
    limit: int = 50,
    base_url: str = "",
) -> dict[str, Any]:
    """Inspect recent GTM workflow audit runs and pending Decision Card gates."""
    err = _validate_slug(project)
    if err:
        return {"ok": False, "error": err}
    return _api_request(
        "GET",
        f"/api/projects/{project}/gtm/workflows/runs",
        params={"limit": limit},
        base_url=base_url,
    )
