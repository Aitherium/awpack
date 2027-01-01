"""Decision-Card-gated Servidora ITSM tools & sovereign Quadlet templates.

Zero external dependencies (Python stdlib only). Covers Servidora's
ServiceNow-compatible and native API surfaces:
- `/api/now/table/{table}` and `/api/now/table/{table}/{sys_id}`
- `/api/now/attachment` and `/api/now/attachment/file`
- `/api/now/stats/{table}`
- `/api/now/import/{table}`
- `/api/sn_sc/servicecatalog/items` and `/order_now`
- `/api/servidora/1/sla/*`
- `/api/servidora/1/flows/*`
- `/api/servidora/1/reports/*`
- `/api/servidora/1/problems/*`

Security invariants:
- Every write tool (`servidora_incident_draft`, `servidora_table_upsert`,
  `servidora_action_dispatch`) fails closed behind an explicit Decision Card
  gate and persists to a `0600` local sovereign ledger.
- Live HTTP calls enforce HTTPS-only URLs (or explicit loopback on incident
  draft listing), reject embedded credentials and disallowed/link-local/metadata
  IPs, disable HTTP redirects, bound response reads, validate path segments
  strictly, and redact secrets from errors.
- `servidora_quadlet_render` emits placeholder secret references only.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_SERVIDORA_IMAGE = "ghcr.io/occupysaas/servidora:dev"
DEFAULT_SERVIDORA_PORT = 8082
DEFAULT_URL = "http://127.0.0.1:8088"
SERVIDORA_OIDC_CALLBACK_PATH = "/api/servidora/1/oidc/callback"
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024

VALID_STATES = ("new", "in_progress", "on_hold", "resolved", "closed", "cancelled")
VALID_PRIORITIES = ("1", "2", "3", "4", "5", "critical", "high", "moderate", "low", "planning")
_DRAFT_PRIORITIES = frozenset({"P1", "P2", "P3", "P4"})
VALID_OPS_RESOURCES = ("stats", "attachments", "catalog", "sla", "flows", "reports", "problems")
VALID_ACTIONS = (
    "catalog_order",
    "attachment_meta",
    "import_record",
    "flow_trigger",
    "problem_create",
    "sla_ack",
    "report_run",
)

_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+$")
_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,120}$")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so credentials never pivot to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for Servidora API requests",
            headers,
            fp,
        )


def _clean_segment(raw: str, label: str = "identifier") -> tuple[str, str]:
    val = (raw or "").strip()
    if not val or val in (".", "..") or not _SEGMENT_RE.match(val):
        return "", f"Invalid {label}: {raw!r}"
    return val, ""


def _redact_secret(text: str, token: str = "") -> str:
    out = str(text or "")
    if token:
        out = out.replace(token, "[REDACTED]")
    out = re.sub(r"(?i)(Bearer\s+|Basic\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", out)
    return out[:300]


def _validate_base_url(servidora_url: str) -> tuple[bool, str, str]:
    base = (servidora_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        return False, "", "servidora_url must be a valid https:// URL"
    if parsed.username or parsed.password:
        return False, "", "servidora_url must not contain embedded credentials"
    host = parsed.hostname.strip().lower()
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_unspecified or ip.is_link_local or ip.is_multicast:
            return False, "", f"Refused disallowed Servidora host address: {host}"
    except ValueError:
        if host in ("metadata.google.internal", "instance-data"):
            return False, "", f"Refused disallowed Servidora metadata host: {host}"
    return True, base, ""


def _auth_headers() -> tuple[dict[str, str], str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "awpack-servidora/0.1.0",
    }
    token = (
        os.environ.get("SERVIDORA_API_TOKEN")
        or os.environ.get("SERVIDORA_BEARER_TOKEN")
        or ""
    ).strip()
    email = os.environ.get("SERVIDORA_EMAIL", "").strip()
    if token and email:
        raw = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {raw}"
    elif token:
        headers["Authorization"] = f"Bearer {token}"
    return headers, token


def _http_json(
    base_url: str,
    method: str,
    path_and_query: str,
    payload: dict[str, Any] | None = None,
    timeout_s: float = 5.0,
) -> tuple[bool, Any, str]:
    ok_url, clean_base, url_err = _validate_base_url(base_url)
    if not ok_url:
        return False, None, url_err

    headers, token = _auth_headers()
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(
        f"{clean_base}{path_and_query}",
        data=data,
        headers=headers,
        method=method.upper(),
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=max(1.0, float(timeout_s))) as resp:
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                return False, None, "Servidora response exceeded 2 MiB size limit"
            if not raw:
                return True, {}, ""
            return True, json.loads(raw.decode("utf-8", errors="replace")), ""
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return False, None, _redact_secret(str(exc), token)


def _resolve_ledger(ledger_path: str = "") -> Path:
    path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "servidora" / "servidora_ledger.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _read_ledger(path: Path) -> dict[str, Any]:
    default: dict[str, Any] = {
        "records": [],
        "attachments": [],
        "catalog_items": [],
        "slas": [],
        "flows": [],
        "reports": [],
        "problems": [],
        "actions": [],
        "pending_cards": [],
    }
    if not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            for key, val in default.items():
                data.setdefault(key, list(val))
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read Servidora ledger %s: %s", path, exc)
    return default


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


def _append_jsonl_0600(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped for %s: %s", path, exc)


def _next_record_number(records: list[dict[str, Any]], table: str) -> str:
    prefix_map = {
        "incident": "INC",
        "change_request": "CHG",
        "problem": "PRB",
        "sc_request": "REQ",
        "sc_req_item": "RITM",
        "cmdb_ci": "CI",
    }
    prefix = prefix_map.get(table.lower(), table[:3].upper() or "REC")
    max_num = 0
    for rec in records:
        if not isinstance(rec, dict):
            continue
        num = str(rec.get("number", ""))
        if num.startswith(prefix):
            tail = num[len(prefix) :]
            if tail.isdigit():
                max_num = max(max_num, int(tail))
    return f"{prefix}{max_num + 1:07d}"


def servidora_list_incidents(state: str = "", base_url: str = "") -> dict[str, Any]:
    """List incidents from live Servidora Table API or local sovereign drafts."""
    url = (base_url or os.environ.get("SERVIDORA_URL") or DEFAULT_URL).strip().rstrip("/")
    st = (state or "").strip().lower()
    parsed = urllib.parse.urlparse(url)
    is_safe_live = (
        (parsed.scheme == "https" and bool(parsed.hostname))
        or (
            parsed.scheme == "http"
            and (parsed.hostname or "").lower() in ("127.0.0.1", "localhost")
        )
    ) and not (parsed.username or parsed.password)
    if is_safe_live:
        try:
            qs = f"?{urllib.parse.urlencode({'sysparm_query': f'state={st}'})}" if st else ""
            headers, _ = _auth_headers()
            req = urllib.request.Request(
                f"{url}/api/now/table/incident{qs}",
                headers=headers,
                method="GET",
            )
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(req, timeout=3.0) as resp:
                raw_bytes = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw_bytes) <= _MAX_RESPONSE_BYTES:
                    raw = json.loads(raw_bytes.decode("utf-8", errors="replace") or "{}")
                    rows = raw.get("result", raw) if isinstance(raw, dict) else raw
                    if isinstance(rows, list):
                        return {
                            "ok": True,
                            "mode": "live-servidora",
                            "url": url,
                            "incidents": rows,
                            "count": len(rows),
                        }
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.debug("Live Servidora incident query failed; using local drafts: %s", exc)

    ledger = Path.home() / ".aither" / "itsm" / "servidora_drafts.jsonl"
    rows: list[dict[str, Any]] = []
    if ledger.is_file():
        for ln in ledger.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict) and (
                    not st or str(obj.get("state") or "").lower() == st
                ):
                    rows.append(obj)
            except ValueError:
                continue
    return {"ok": True, "mode": "local-drafts", "url": url, "incidents": rows, "count": len(rows)}


def servidora_incident_draft(
    short_description: str,
    priority: str = "P3",
    category: str = "infrastructure",
    decision_card_approved: bool = False,
) -> dict[str, Any]:
    """Draft a Servidora ITSM incident; filing requires explicit Decision Card approval."""
    desc = " ".join(str(short_description or "").split())[:240]
    if not desc:
        return {"ok": False, "error": "short_description is required"}
    prio = (priority or "P3").strip().upper()
    if prio not in _DRAFT_PRIORITIES:
        return {"ok": False, "error": "priority must be one of P1, P2, P3, P4"}
    cat = (
        re.sub(r"[^a-z0-9_-]", "", (category or "infrastructure").strip().lower())
        or "infrastructure"
    )
    draft = {
        "short_description": desc,
        "priority": prio,
        "category": cat,
        "state": "new" if decision_card_approved else "draft_pending_decision_card",
    }
    if not decision_card_approved:
        return {
            "ok": True,
            "decision_card_required": True,
            "draft": draft,
            "message": (
                "Set decision_card_approved=True after owner Decision Card approval "
                "to record/file."
            ),
        }
    ledger = Path.home() / ".aither" / "itsm" / "servidora_drafts.jsonl"
    _append_jsonl_0600(ledger, draft)
    return {"ok": True, "decision_card_required": False, "recorded": True, "draft": draft}


def servidora_table_query(
    table: str = "incident",
    query: str = "",
    state: str = "",
    priority: str = "",
    assignment_group: str = "",
    limit: int = 50,
    servidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Query Servidora Table API (`/api/now/table/{table}`) or local ledger."""
    tbl, err = _clean_segment(table or "incident", "table")
    if err:
        return {"ok": False, "error": err}
    lim = max(1, min(200, int(limit)))

    if (servidora_url or "").strip():
        params: dict[str, Any] = {"sysparm_limit": lim}
        q_parts: list[str] = []
        if (query or "").strip():
            q_parts.append(query.strip())
        if (state or "").strip():
            q_parts.append(f"state={state.strip()}")
        if (priority or "").strip():
            q_parts.append(f"priority={priority.strip()}")
        if (assignment_group or "").strip():
            q_parts.append(f"assignment_group={assignment_group.strip()}")
        if q_parts:
            params["sysparm_query"] = "^".join(q_parts)
        q_tbl = urllib.parse.quote(tbl, safe="")
        endpoint = f"/api/now/table/{q_tbl}?{urllib.parse.urlencode(params)}"
        ok, data, http_err = _http_json(servidora_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": http_err}
        raw = data.get("result", []) if isinstance(data, dict) else []
        rows = raw if isinstance(raw, list) else [raw]
        return {
            "ok": True,
            "source": "live",
            "table": tbl,
            "endpoint": endpoint,
            "count": len(rows[:lim]),
            "records": rows[:lim],
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    st = (state or "").strip().lower()
    pr = (priority or "").strip().lower()
    ag = (assignment_group or "").strip().lower()
    q = (query or "").strip().lower()

    matched: list[dict[str, Any]] = []
    for rec in ledger.get("records", []):
        if not isinstance(rec, dict):
            continue
        if str(rec.get("table", "")).lower() != tbl.lower():
            continue
        if st and str(rec.get("state", "")).lower() != st:
            continue
        if pr and str(rec.get("priority", "")).lower() != pr:
            continue
        if ag and str(rec.get("assignment_group", "")).lower() != ag:
            continue
        if q:
            hay = " ".join(
                [
                    str(rec.get("sys_id", "")),
                    str(rec.get("number", "")),
                    str(rec.get("short_description", "")),
                    str(rec.get("description", "")),
                ]
            ).lower()
            if q not in hay:
                continue
        matched.append(rec)

    matched.sort(key=lambda r: str(r.get("updated_at", "")), reverse=True)
    return {
        "ok": True,
        "source": "local_ledger",
        "table": tbl,
        "ledger_path": str(path),
        "count": len(matched[:lim]),
        "records": matched[:lim],
    }


def servidora_table_upsert(
    short_description: str,
    table: str = "incident",
    record_id: str = "",
    description: str = "",
    state: str = "new",
    priority: str = "3",
    assignment_group: str = "",
    fields: dict[str, Any] | None = None,
    approved: bool = False,
    decision_card_id: str = "",
    servidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Create or update a Servidora table record behind a fail-closed Decision Card gate."""
    tbl, err = _clean_segment(table or "incident", "table")
    if err:
        return {"ok": False, "error": err}

    clean_short = (short_description or "").strip()
    if len(clean_short) < 2:
        return {"ok": False, "error": "short_description must be at least 2 characters"}

    st = (state or "new").strip().lower()
    if st not in VALID_STATES:
        return {"ok": False, "error": f"state must be one of {VALID_STATES}"}

    pr = (priority or "3").strip().lower()
    if pr not in VALID_PRIORITIES:
        return {"ok": False, "error": f"priority must be one of {VALID_PRIORITIES}"}

    clean_rid = ""
    if (record_id or "").strip():
        clean_rid, rid_err = _clean_segment(record_id, "record_id")
        if rid_err:
            return {"ok": False, "error": rid_err}

    extra_fields = dict(fields) if isinstance(fields, dict) else {}
    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_servidora_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "servidora_table_upsert",
            "table": tbl,
            "record_id": clean_rid,
            "short_description": clean_short,
            "state": st,
            "priority": pr,
            "assignment_group": (assignment_group or "").strip(),
            "created_at": now,
        }
        ledger["pending_cards"].append(proposal)
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "table": tbl,
            "mutated": False,
            "approval_hint": (
                "Re-invoke servidora_table_upsert with approved=True, "
                f"decision_card_id={card_id!r} after owner confirmation."
            ),
        }

    live_result: Any = None
    if (servidora_url or "").strip():
        body = {
            **extra_fields,
            "short_description": clean_short,
            "description": (description or "").strip(),
            "state": st,
            "priority": pr,
            "assignment_group": (assignment_group or "").strip(),
        }
        if clean_rid:
            q_tbl = urllib.parse.quote(tbl, safe="")
            q_rid = urllib.parse.quote(clean_rid, safe="")
            endpoint = f"/api/now/table/{q_tbl}/{q_rid}"
            ok_live, live_data, live_err = _http_json(
                servidora_url, "PATCH", endpoint, payload=body, timeout_s=timeout_s
            )
        else:
            endpoint = f"/api/now/table/{urllib.parse.quote(tbl, safe='')}"
            ok_live, live_data, live_err = _http_json(
                servidora_url, "POST", endpoint, payload=body, timeout_s=timeout_s
            )
        if not ok_live:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": live_err}
        live_result = (
            live_data.get("result", live_data) if isinstance(live_data, dict) else live_data
        )
        if isinstance(live_result, dict) and live_result.get("sys_id"):
            clean_rid = str(live_result["sys_id"])

    records = ledger["records"]
    existing = next(
        (
            r
            for r in records
            if isinstance(r, dict)
            and clean_rid
            and str(r.get("sys_id", "")) == clean_rid
            and str(r.get("table", "")).lower() == tbl.lower()
        ),
        None,
    )

    if existing is not None:
        existing["short_description"] = clean_short
        existing["description"] = (description or "").strip()
        existing["state"] = st
        existing["priority"] = pr
        existing["assignment_group"] = (assignment_group or "").strip()
        existing["fields"] = extra_fields
        existing["decision_card_id"] = decision_card_id.strip()
        existing["updated_at"] = now
        rec = existing
        action = "updated"
    else:
        sys_id = clean_rid or f"srv_{secrets.token_hex(6)}"
        number = _next_record_number(records, tbl)
        rec = {
            "sys_id": sys_id,
            "number": number,
            "table": tbl,
            "short_description": clean_short,
            "description": (description or "").strip(),
            "state": st,
            "priority": pr,
            "assignment_group": (assignment_group or "").strip(),
            "fields": extra_fields,
            "decision_card_id": decision_card_id.strip(),
            "created_at": now,
            "updated_at": now,
        }
        records.append(rec)
        action = "created"

    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": action,
        "mutated": True,
        "record": rec,
        "ledger_path": str(path),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out


def _ops_endpoint(resource: str, table: str, target_id: str, query: str, limit: int) -> str:
    q_tbl = urllib.parse.quote(table, safe="")
    q_id = urllib.parse.quote(target_id, safe="") if target_id else ""
    params: dict[str, Any] = {"limit": limit}
    if query:
        params["query"] = query

    if resource == "stats":
        stats_params = {"sysparm_count": "true"}
        if query:
            stats_params["sysparm_query"] = query
        return f"/api/now/stats/{q_tbl}?{urllib.parse.urlencode(stats_params)}"
    if resource == "attachments":
        att_params: dict[str, Any] = {"sysparm_limit": limit}
        if table:
            att_params["table_name"] = table
        if target_id:
            att_params["table_sys_id"] = target_id
        return f"/api/now/attachment?{urllib.parse.urlencode(att_params)}"
    if resource == "catalog":
        if q_id:
            return f"/api/sn_sc/servicecatalog/items/{q_id}"
        return f"/api/sn_sc/servicecatalog/items?{urllib.parse.urlencode(params)}"
    qs = urllib.parse.urlencode(params)
    if resource == "sla":
        return f"/api/servidora/1/sla/{q_id}" if q_id else f"/api/servidora/1/sla?{qs}"
    if resource == "flows":
        return f"/api/servidora/1/flows/{q_id}" if q_id else f"/api/servidora/1/flows?{qs}"
    if resource == "reports":
        return f"/api/servidora/1/reports/{q_id}" if q_id else f"/api/servidora/1/reports?{qs}"
    # problems
    return f"/api/servidora/1/problems/{q_id}" if q_id else f"/api/servidora/1/problems?{qs}"


def servidora_ops_query(
    resource: str = "stats",
    table: str = "incident",
    target_id: str = "",
    query: str = "",
    limit: int = 50,
    servidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Read Servidora stats, attachments, catalog, SLAs, flows, reports, or problems."""
    res = (resource or "stats").strip().lower()
    if res not in VALID_OPS_RESOURCES:
        return {"ok": False, "error": f"resource must be one of {VALID_OPS_RESOURCES}"}

    tbl, tbl_err = _clean_segment(table or "incident", "table")
    if tbl_err:
        return {"ok": False, "error": tbl_err}

    clean_tid = ""
    if (target_id or "").strip():
        clean_tid, tid_err = _clean_segment(target_id, "target_id")
        if tid_err:
            return {"ok": False, "error": tid_err}

    lim = max(1, min(200, int(limit)))
    endpoint = _ops_endpoint(res, tbl, clean_tid, (query or "").strip(), lim)

    if (servidora_url or "").strip():
        ok, data, http_err = _http_json(servidora_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {
                "ok": False,
                "source": "live",
                "resource": res,
                "endpoint": endpoint,
                "error": http_err,
            }
        return {
            "ok": True,
            "source": "live",
            "resource": res,
            "endpoint": endpoint,
            "data": data,
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)

    if res == "stats":
        rows = [
            r
            for r in ledger.get("records", [])
            if isinstance(r, dict) and str(r.get("table", "")).lower() == tbl.lower()
        ]
        by_state: dict[str, int] = {}
        by_priority: dict[str, int] = {}
        for r in rows:
            st = str(r.get("state", "unknown"))
            pr = str(r.get("priority", "unknown"))
            by_state[st] = by_state.get(st, 0) + 1
            by_priority[pr] = by_priority.get(pr, 0) + 1
        return {
            "ok": True,
            "source": "local_ledger",
            "resource": "stats",
            "endpoint": endpoint,
            "table": tbl,
            "stats": {
                "count": len(rows),
                "by_state": by_state,
                "by_priority": by_priority,
            },
        }

    bucket_map = {
        "attachments": "attachments",
        "catalog": "catalog_items",
        "sla": "slas",
        "flows": "flows",
        "reports": "reports",
        "problems": "problems",
    }
    items = [x for x in ledger.get(bucket_map[res], []) if isinstance(x, dict)]
    if clean_tid:
        items = [
            x
            for x in items
            if clean_tid
            in (str(x.get("id", "")), str(x.get("sys_id", "")), str(x.get("table_sys_id", "")))
        ]
    q = (query or "").strip().lower()
    if q:
        items = [x for x in items if q in json.dumps(x).lower()]

    return {
        "ok": True,
        "source": "local_ledger",
        "resource": res,
        "endpoint": endpoint,
        "ledger_path": str(path),
        "count": len(items[:lim]),
        "items": items[:lim],
    }


def _action_endpoint(action: str, table: str, target_id: str) -> tuple[str, str]:
    q_tbl = urllib.parse.quote(table, safe="")
    q_id = urllib.parse.quote(target_id, safe="") if target_id else ""
    if action == "catalog_order":
        if not q_id:
            return "", "catalog_order requires target_id (catalog item id)"
        return f"/api/sn_sc/servicecatalog/items/{q_id}/order_now", ""
    if action == "attachment_meta":
        return "/api/now/attachment/file", ""
    if action == "import_record":
        return f"/api/now/import/{q_tbl}", ""
    if action == "flow_trigger":
        if not q_id:
            return "", "flow_trigger requires target_id (flow id)"
        return f"/api/servidora/1/flows/{q_id}/trigger", ""
    if action == "problem_create":
        return "/api/servidora/1/problems", ""
    if action == "sla_ack":
        if not q_id:
            return "", "sla_ack requires target_id (sla id)"
        return f"/api/servidora/1/sla/{q_id}/acknowledge", ""
    # report_run
    if not q_id:
        return "", "report_run requires target_id (report id)"
    return f"/api/servidora/1/reports/{q_id}/run", ""


def servidora_action_dispatch(
    action: str,
    table: str = "incident",
    target_id: str = "",
    payload: dict[str, Any] | None = None,
    approved: bool = False,
    decision_card_id: str = "",
    servidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Dispatch a Decision-Card-gated Servidora write action across ops endpoints."""
    act = (action or "").strip().lower()
    if act not in VALID_ACTIONS:
        return {"ok": False, "error": f"action must be one of {VALID_ACTIONS}"}

    tbl, tbl_err = _clean_segment(table or "incident", "table")
    if tbl_err:
        return {"ok": False, "error": tbl_err}

    clean_tid = ""
    if (target_id or "").strip():
        clean_tid, tid_err = _clean_segment(target_id, "target_id")
        if tid_err:
            return {"ok": False, "error": tid_err}

    endpoint, ep_err = _action_endpoint(act, tbl, clean_tid)
    if ep_err:
        return {"ok": False, "error": ep_err}

    body = dict(payload) if isinstance(payload, dict) else {}
    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_srvact_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": act,
            "table": tbl,
            "target_id": clean_tid,
            "endpoint": endpoint,
            "created_at": now,
        }
        ledger["pending_cards"].append(proposal)
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "action": act,
            "endpoint": endpoint,
            "mutated": False,
            "approval_hint": (
                "Re-invoke servidora_action_dispatch with approved=True, "
                f"decision_card_id={card_id!r} after owner confirmation."
            ),
        }

    live_result: Any = None
    if (servidora_url or "").strip():
        ok_live, live_data, live_err = _http_json(
            servidora_url, "POST", endpoint, payload=body, timeout_s=timeout_s
        )
        if not ok_live:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": live_err}
        live_result = live_data

    action_id = f"act_{secrets.token_hex(5)}"
    entry = {
        "id": action_id,
        "action": act,
        "table": tbl,
        "target_id": clean_tid,
        "endpoint": endpoint,
        "payload": body,
        "decision_card_id": decision_card_id.strip(),
        "created_at": now,
    }
    ledger["actions"].append(entry)

    if act == "problem_create":
        ledger["problems"].append(
            {
                "id": f"prb_{secrets.token_hex(5)}",
                "number": _next_record_number(ledger["problems"], "problem"),
                **body,
                "decision_card_id": decision_card_id.strip(),
                "created_at": now,
            }
        )
    elif act == "attachment_meta":
        ledger["attachments"].append(
            {
                "id": f"att_{secrets.token_hex(5)}",
                "table_name": tbl,
                "table_sys_id": clean_tid,
                **body,
                "decision_card_id": decision_card_id.strip(),
                "created_at": now,
            }
        )

    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": "dispatched",
        "mutated": True,
        "action": act,
        "endpoint": endpoint,
        "entry": entry,
        "ledger_path": str(path),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out


def servidora_quadlet_render(
    hostname: str = "servidora.aitherium.com",
    listen_port: int = DEFAULT_SERVIDORA_PORT,
    oidc_issuer: str = "https://zeroauthy.aitherium.com/",
    oidc_client_id: str = "servidora",
    oidc_name: str = "ZeroAuthy SSO",
    sophidora_url: str = "https://sophidora.aitherium.com",
    gidora_networks: str = "127.0.0.0/8,100.64.0.0/10",
    smtp_addr: str = "127.0.0.1:1025",
    network_name: str = "aither-network.network",
    image: str = DEFAULT_SERVIDORA_IMAGE,
    env_file: str = "/etc/aither/aither-servidora.env",
    slice_name: str = "aither.slice",
    tunnel_origin_host: str = "10.89.2.1",
    port: int | None = None,
) -> dict[str, Any]:
    """Render Podman Quadlet + ZeroAuthy OIDC + tunnel-routes snippet (zero secrets)."""
    host = (
        (hostname or "")
        .strip()
        .removeprefix("https://")
        .removeprefix("http://")
        .rstrip("/")
    )
    if not host or not _HOST_RE.match(host):
        return {"ok": False, "error": f"Invalid hostname: {hostname!r}"}

    resolved_port = int(port if port is not None else listen_port)
    if resolved_port < 1 or resolved_port > 65535:
        return {"ok": False, "error": f"listen_port must be 1..65535, got {resolved_port}"}

    issuer = (oidc_issuer or "").strip()
    if not issuer.startswith("https://"):
        return {"ok": False, "error": f"oidc_issuer must use https://, got {oidc_issuer!r}"}
    if not issuer.endswith("/"):
        issuer = issuer + "/"

    cid = (oidc_client_id or "").strip()
    if not cid:
        return {"ok": False, "error": "oidc_client_id must not be empty"}

    wiki_url = (sophidora_url or "").strip().rstrip("/")
    if wiki_url and not wiki_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        return {"ok": False, "error": f"sophidora_url must use https://, got {sophidora_url!r}"}

    redirect_uri = f"https://{host}{SERVIDORA_OIDC_CALLBACK_PATH}"
    oidc_settings: dict[str, Any] = {
        "issuer": issuer,
        "discovery_url": f"{issuer}.well-known/openid-configuration",
        "client_id": cid,
        "client_secret": "<SET_FROM_SECRET_STORE>",
        "redirect_uri": redirect_uri,
        "scopes": ["openid", "profile", "email"],
        "use_pkce": True,
        "button_name": (oidc_name or "ZeroAuthy SSO").strip(),
    }

    container_unit = f"""# Generated by awpack/packs/servidora servidora_quadlet_render
# Place in /etc/containers/systemd/aither-servidora.container
[Unit]
Description=Servidora Sovereign ITSM Desk (OccupySaaS Apache-2.0)
After=network-online.target
Wants=network-online.target

[Container]
ContainerName=aither-servidora
Image={image}
Network={network_name}
NetworkAlias=aither-servidora
ReadOnly=true
DropCapability=ALL
NoNewPrivileges=true
PublishPort=127.0.0.1:{resolved_port}:8080
PublishPort={tunnel_origin_host}:{resolved_port}:8080
Environment=SERVIDORA_URL=https://{host}
Environment=SERVIDORA_OIDC_ISSUER={issuer}
Environment=SERVIDORA_OIDC_CLIENT_ID={cid}
Environment=SERVIDORA_OIDC_NAME={(oidc_name or "ZeroAuthy SSO").strip()}
Environment=SERVIDORA_SOPHIDORA_URL={wiki_url}
EnvironmentFile={env_file}
HealthCmd=wget -qO- http://127.0.0.1:8080/healthz
HealthInterval=30s
PodmanArgs=--memory=1024m

[Service]
Slice={slice_name}
Restart=always
TimeoutStartSec=90

[Install]
WantedBy=multi-user.target
"""

    env_example = f"""# Runtime secrets for aither-servidora ({env_file}, chmod 0600)
# Never commit real secrets to git.
SERVIDORA_URL=https://{host}
SERVIDORA_DATABASE_URL=postgres://servidora:<SET_FROM_SECRET_STORE>@postgres:5432/servidora
SERVIDORA_OIDC_ISSUER={issuer}
SERVIDORA_OIDC_CLIENT_ID={cid}
SERVIDORA_OIDC_CLIENT_SECRET=<SET_FROM_SECRET_STORE>
SERVIDORA_OIDC_NAME={(oidc_name or "ZeroAuthy SSO").strip()}
SERVIDORA_GIDORA_NETWORKS={gidora_networks}
SERVIDORA_SOPHIDORA_URL={wiki_url}
SERVIDORA_SOPHIDORA_SPACE=ITSM
SERVIDORA_SOPHIDORA_TOKEN=<SET_FROM_SECRET_STORE>
SERVIDORA_SMTP_ADDR={smtp_addr}
SERVIDORA_SMTP_FROM=itsm@{host}
"""

    tunnel_route_yaml = f"""  # Paste into AitherOS/config/tunnel-routes.yaml under `routes:`:
  - hostname: "{host}"
    service: "http://{tunnel_origin_host}:{resolved_port}"
    description: "Servidora Sovereign ITSM (ServiceNow Table API + ZeroAuthy OIDC)"
    health_check: /healthz
    critical: false
"""

    units = {
        "aither-servidora.container": container_unit,
        "aither-servidora.env.example": env_example,
        "zeroauthy-oidc.json": json.dumps(oidc_settings, indent=2) + "\n",
        "tunnel-routes.snippet.yaml": tunnel_route_yaml,
    }

    return {
        "ok": True,
        "hostname": host,
        "port": resolved_port,
        "listen_port": resolved_port,
        "quadlet": container_unit,
        "env_example": env_example,
        "oidc_callback_url": redirect_uri,
        "oidc_settings": oidc_settings,
        "tunnel_route_yaml": tunnel_route_yaml,
        "files": sorted(units.keys()),
        "units": units,
    }
