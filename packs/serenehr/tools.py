"""Decision-Card-gated SereneHR HRIS tools & sovereign Quadlet templates.

Zero external dependencies (Python stdlib only). Covers SereneHR's real
BambooHR-compatible and native API surfaces from `occupysaas/serenehr`:
- `GET /api/v1/employees/directory` and `GET /api/serenehr/1/directory`
- `GET /api/v1/employees`, `POST /api/v1/employees`, `GET /api/v1/employees/{id}`
- `GET /api/v1/employees/{employeeId}/time_off/calculator`
- `GET /api/serenehr/1/employees/{id}/time-off`
- `GET /api/v1/time_off/requests`
- `PUT /api/v1/employees/{employeeId}/time_off/request`
- `PUT /api/v1/time_off/requests/{requestId}/status`
- `GET /api/v1/whos-out`
- `GET /api/serenehr/1/oidc/callback` and `GET /healthz`

Security invariants:
- Every write tool (`serenehr_time_off_decision`, `serenehr_employee_onboard`)
  fails closed behind an explicit Decision Card gate (`approved=True` +
  non-empty `decision_card_id`) and persists to a `0600` local sovereign ledger.
- Live HTTP calls enforce HTTPS-only URLs, reject embedded credentials, block
  loopback/RFC1918/link-local/CGNAT/IPv4-mapped IPv6/metadata hosts, disable
  HTTP redirects (`_NoRedirectHandler`), enforce a hard 2 MiB response cap,
  validate path segments strictly, and redact secrets from errors.
- `serenehr_quadlet_render` emits placeholder secret references only.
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

DEFAULT_SERENEHR_IMAGE = "ghcr.io/occupysaas/serenehr:dev"
DEFAULT_SERENEHR_PORT = 8084
SERENEHR_OIDC_CALLBACK_PATH = "/api/serenehr/1/oidc/callback"
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024

VALID_TIME_OFF_QUERY_MODES = ("balances", "requests", "whos_out")
VALID_TIME_OFF_REQUEST_STATUSES = ("requested", "approved", "denied", "declined")
VALID_TIME_OFF_DECISION_STATUSES = ("approved", "denied", "declined", "canceled", "cancelled")
VALID_POLICY_TYPES = ("accruing", "discretionary", "manual")
VALID_ONBOARDING_KINDS = ("onboarding", "offboarding")

_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+$")
_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,120}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "metadata",
    }
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so HR credentials never pivot to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for SereneHR API requests",
            headers,
            fp,
        )


def _clean_segment(raw: str, label: str = "identifier") -> tuple[str, str]:
    val = (raw or "").strip()
    if not val or val in (".", "..") or not _SEGMENT_RE.match(val):
        return "", f"Invalid {label}: {raw!r}"
    return val, ""


def _clean_date(raw: str, label: str = "date") -> tuple[str, str]:
    val = (raw or "").strip()
    if not val:
        return "", ""
    if not _DATE_RE.match(val):
        return "", f"Invalid {label} (expected YYYY-MM-DD): {raw!r}"
    return val, ""


def _redact_secret(text: str, token: str = "") -> str:
    out = str(text or "")
    if token:
        out = out.replace(token, "[REDACTED]")
    out = re.sub(
        r"(?i)(Bearer\s+|Basic\s+)[A-Za-z0-9._~+/=-]+",
        r"\1[REDACTED]",
        out,
    )
    return out[:300]


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return True
        return (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
        )
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
        or ip in _CGNAT_NET
    )


def _validate_base_url(serenehr_url: str) -> tuple[bool, str, str]:
    base = (serenehr_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        return False, "", "serenehr_url must be a valid https:// URL"
    if parsed.username or parsed.password:
        return False, "", "serenehr_url must not contain embedded credentials"
    host = parsed.hostname.strip().lower().rstrip(".")
    if not host:
        return False, "", "serenehr_url hostname must not be empty"
    if (
        host in _BLOCKED_METADATA_HOSTS
        or host.endswith(".localhost")
        or host.endswith(".internal")
        or host.endswith(".local")
    ):
        return False, "", f"Refused disallowed SereneHR host: {host}"
    if host.startswith("::ffff:") or ":ffff:" in host:
        return False, "", f"Refused disallowed IPv4-mapped IPv6 host: {host}"
    try:
        ip = ipaddress.ip_address(host)
        if _is_blocked_ip(ip):
            return False, "", f"Refused disallowed SereneHR host address: {host}"
    except ValueError:
        if host.isdigit() or re.match(r"^0x[0-9a-f]+$", host):
            return False, "", f"Refused numeric IP literal host: {host}"
    return True, base, ""


def _auth_headers(api_token: str = "", email: str = "") -> tuple[dict[str, str], str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "awpack-serenehr/0.1.0",
    }
    token = (
        api_token
        or os.environ.get("SERENEHR_API_TOKEN")
        or os.environ.get("SERENEHR_BEARER_TOKEN")
        or ""
    ).strip()
    acct_email = (email or os.environ.get("SERENEHR_EMAIL") or "").strip()
    if token and acct_email:
        raw = base64.b64encode(f"{acct_email}:{token}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {raw}"
    elif token:
        headers["Authorization"] = f"Bearer {token}"
    return headers, token


def _http_json(
    base_url: str,
    method: str,
    path_and_query: str,
    payload: dict[str, Any] | None = None,
    api_token: str = "",
    email: str = "",
    timeout_s: float = 5.0,
) -> tuple[bool, Any, str]:
    ok, base, err = _validate_base_url(base_url)
    if not ok:
        return False, None, err
    headers, token = _auth_headers(api_token=api_token, email=email)
    data_bytes: bytes | None = None
    if payload is not None:
        data_bytes = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"{base}{path_and_query}",
        data=data_bytes,
        headers=headers,
        method=method.upper(),
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=max(1.0, float(timeout_s))) as resp:
            content_len = resp.headers.get("Content-Length") if resp.headers else None
            if content_len and content_len.strip().isdigit():
                if int(content_len.strip()) > _MAX_RESPONSE_BYTES:
                    return False, None, "SereneHR upstream response exceeds 2 MiB cap"
            raw_bytes = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw_bytes) > _MAX_RESPONSE_BYTES:
                return False, None, "SereneHR upstream response exceeds 2 MiB cap"
            raw = raw_bytes.decode("utf-8", errors="replace")
            if not raw.strip():
                return True, {}, ""
            return True, json.loads(raw), ""
    except urllib.error.HTTPError as exc:
        body_snippet = ""
        try:
            err_bytes = exc.read(1024) if exc.fp else b""
            body_snippet = err_bytes.decode("utf-8", errors="replace")
        except OSError:
            body_snippet = ""
        detail = f"HTTP {exc.code}: {exc.reason}"
        if body_snippet:
            detail = f"{detail} ({body_snippet[:160]})"
        return False, None, _redact_secret(detail, token)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return False, None, _redact_secret(str(exc), token)


def _resolve_ledger(ledger_path: str = "") -> Path:
    path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "serenehr" / "serenehr_ledger.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _read_ledger(path: Path) -> dict[str, Any]:
    empty: dict[str, Any] = {
        "employees": [],
        "time_off_balances": [],
        "time_off_requests": [],
        "onboarding_workflows": [],
        "pending_cards": [],
    }
    if not path.is_file():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            for key, default in empty.items():
                data.setdefault(key, list(default))
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read SereneHR ledger %s: %s", path, exc)
    return empty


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


def serenehr_directory(
    department: str = "",
    query: str = "",
    only_current: bool = True,
    use_native_endpoint: bool = False,
    limit: int = 100,
    serenehr_url: str = "",
    api_token: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """List employees from SereneHR directory (`/api/v1/employees/directory`) or 0600 ledger."""
    lim = max(1, min(500, int(limit)))
    dept = (department or "").strip().lower()
    q = (query or "").strip().lower()

    if (serenehr_url or "").strip():
        if use_native_endpoint:
            path_q = "/api/serenehr/1/directory"
        else:
            qs = urllib.parse.urlencode({"onlyCurrent": "true" if only_current else "false"})
            path_q = f"/api/v1/employees/directory?{qs}"
        ok, data, err = _http_json(
            serenehr_url,
            "GET",
            path_q,
            api_token=api_token,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "error": err}
        raw_list = []
        if isinstance(data, dict):
            raw_list = data.get("people") if use_native_endpoint else data.get("employees")
            if not isinstance(raw_list, list):
                raw_list = []
        elif isinstance(data, list):
            raw_list = data
        employees = _filter_employees(raw_list, dept=dept, q=q)[:lim]
        return {
            "ok": True,
            "source": "live",
            "endpoint": path_q,
            "count": len(employees),
            "employees": employees,
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    employees = _filter_employees(ledger.get("employees", []), dept=dept, q=q)[:lim]
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "count": len(employees),
        "employees": employees,
    }


def _filter_employees(
    items: list[Any],
    dept: str = "",
    q: str = "",
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        item_dept = str(item.get("department") or "").strip().lower()
        if dept and item_dept != dept:
            continue
        if q:
            hay = " ".join(
                str(item.get(k) or "")
                for k in (
                    "id",
                    "employeeNumber",
                    "firstName",
                    "lastName",
                    "displayName",
                    "workEmail",
                    "jobTitle",
                    "department",
                )
            ).lower()
            if q not in hay:
                continue
        matched.append(item)
    return matched


def serenehr_employee_get(
    employee_id: str,
    fields: list[str] | None = None,
    only_current: bool = True,
    serenehr_url: str = "",
    api_token: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Fetch one employee profile (`GET /api/v1/employees/{id}`) or local 0600 ledger."""
    emp_id, seg_err = _clean_segment(employee_id, "employee_id")
    if seg_err:
        return {"ok": False, "error": seg_err}

    if (serenehr_url or "").strip():
        params: dict[str, str] = {"onlyCurrent": "true" if only_current else "false"}
        if fields:
            clean_fields = [
                re.sub(r"[^a-zA-Z0-9_]", "", str(f).strip())
                for f in fields
                if str(f).strip()
            ]
            clean_fields = [f for f in clean_fields if f]
            if clean_fields:
                params["fields"] = ",".join(clean_fields)
        qs = urllib.parse.urlencode(params)
        path_q = f"/api/v1/employees/{urllib.parse.quote(emp_id)}?{qs}"
        ok, data, err = _http_json(
            serenehr_url,
            "GET",
            path_q,
            api_token=api_token,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "error": err}
        return {"ok": True, "source": "live", "endpoint": path_q, "employee": data}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    found = next(
        (
            e
            for e in ledger.get("employees", [])
            if isinstance(e, dict) and str(e.get("id", "")) == emp_id
        ),
        None,
    )
    if found is None:
        return {"ok": False, "source": "local_ledger", "error": f"Employee not found: {emp_id}"}
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "employee": found,
    }


def serenehr_time_off_query(
    mode: str = "balances",
    employee_id: str = "",
    start_date: str = "",
    end_date: str = "",
    status: str = "",
    time_off_type: str = "",
    precision: int | None = None,
    serenehr_url: str = "",
    api_token: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Query SereneHR time-off balances, requests, or who's-out calendar."""
    m = (mode or "balances").strip().lower()
    if m not in VALID_TIME_OFF_QUERY_MODES:
        return {"ok": False, "error": f"mode must be one of {VALID_TIME_OFF_QUERY_MODES}"}

    s_date, s_err = _clean_date(start_date, "start_date")
    if s_err:
        return {"ok": False, "error": s_err}
    e_date, e_err = _clean_date(end_date, "end_date")
    if e_err:
        return {"ok": False, "error": e_err}

    clean_emp = ""
    if (employee_id or "").strip():
        clean_emp, emp_err = _clean_segment(employee_id, "employee_id")
        if emp_err:
            return {"ok": False, "error": emp_err}

    if (serenehr_url or "").strip():
        if m == "balances":
            if not clean_emp:
                return {"ok": False, "error": "employee_id is required for mode='balances'"}
            params: dict[str, str] = {}
            if e_date:
                params["end"] = e_date
            if precision is not None:
                params["precision"] = str(max(0, min(4, int(precision))))
            qs = f"?{urllib.parse.urlencode(params)}" if params else ""
            path_q = f"/api/v1/employees/{urllib.parse.quote(clean_emp)}/time_off/calculator{qs}"
        elif m == "requests":
            params = {}
            if clean_emp:
                params["employeeId"] = clean_emp
            if s_date:
                params["start"] = s_date
            if e_date:
                params["end"] = e_date
            if (status or "").strip():
                params["status"] = status.strip().lower()
            if (time_off_type or "").strip():
                params["type"] = time_off_type.strip()
            qs = f"?{urllib.parse.urlencode(params)}" if params else ""
            path_q = f"/api/v1/time_off/requests{qs}"
        else:
            if not s_date or not e_date:
                return {
                    "ok": False,
                    "error": "start_date and end_date (YYYY-MM-DD) are required for whos_out",
                }
            qs = urllib.parse.urlencode({"start": s_date, "end": e_date})
            path_q = f"/api/v1/whos-out?{qs}"

        ok, data, err = _http_json(
            serenehr_url,
            "GET",
            path_q,
            api_token=api_token,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "error": err}
        items = data if isinstance(data, list) else (data.get("items", [data]) if data else [])
        return {
            "ok": True,
            "source": "live",
            "mode": m,
            "endpoint": path_q,
            "count": len(items),
            "items": items,
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    if m == "balances":
        rows = [
            b
            for b in ledger.get("time_off_balances", [])
            if isinstance(b, dict)
            and (not clean_emp or str(b.get("employeeId", "")) == clean_emp)
        ]
    elif m == "requests":
        st = (status or "").strip().lower()
        tt = (time_off_type or "").strip().lower()
        rows = [
            r
            for r in ledger.get("time_off_requests", [])
            if isinstance(r, dict)
            and (not clean_emp or str(r.get("employeeId", "")) == clean_emp)
            and (not st or str(r.get("status", "")).lower() == st)
            and (not tt or str(r.get("timeOffTypeId", "")).lower() == tt)
        ]
    else:
        rows = [
            r
            for r in ledger.get("time_off_requests", [])
            if isinstance(r, dict)
            and str(r.get("status", "")).lower() == "approved"
            and (not s_date or str(r.get("end", "")) >= s_date)
            and (not e_date or str(r.get("start", "")) <= e_date)
        ]

    return {
        "ok": True,
        "source": "local_ledger",
        "mode": m,
        "ledger_path": str(path),
        "count": len(rows),
        "items": rows,
    }


def serenehr_time_off_decision(
    action: str,
    employee_id: str = "",
    request_id: str = "",
    time_off_type_id: str = "",
    start_date: str = "",
    end_date: str = "",
    status: str = "approved",
    amount: float | None = None,
    note: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    serenehr_url: str = "",
    api_token: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Decision-Card-gated time-off request creation or approval/denial.

    - `action="request"`: `PUT /api/v1/employees/{employeeId}/time_off/request`
    - `action="decide"`: `PUT /api/v1/time_off/requests/{requestId}/status`
    """
    act = (action or "").strip().lower()
    if act not in ("request", "decide"):
        return {"ok": False, "error": "action must be 'request' or 'decide'"}

    clean_emp = ""
    clean_req = ""
    s_date = ""
    e_date = ""
    st = (status or "").strip().lower()

    if act == "request":
        clean_emp, emp_err = _clean_segment(employee_id, "employee_id")
        if emp_err:
            return {"ok": False, "error": emp_err}
        s_date, s_err = _clean_date(start_date, "start_date")
        e_date, e_err = _clean_date(end_date, "end_date")
        if s_err or e_err or not s_date or not e_date:
            return {"ok": False, "error": "Valid start_date and end_date (YYYY-MM-DD) required"}
        if s_date > e_date:
            return {"ok": False, "error": "start_date must be <= end_date"}
        if not (time_off_type_id or "").strip():
            return {"ok": False, "error": "time_off_type_id is required for action='request'"}
        st = st or "requested"
        if st not in VALID_TIME_OFF_REQUEST_STATUSES:
            return {
                "ok": False,
                "error": f"status must be one of {VALID_TIME_OFF_REQUEST_STATUSES}",
            }
    else:
        clean_req, req_err = _clean_segment(request_id, "request_id")
        if req_err:
            return {"ok": False, "error": req_err}
        if st not in VALID_TIME_OFF_DECISION_STATUSES:
            return {
                "ok": False,
                "error": f"status must be one of {VALID_TIME_OFF_DECISION_STATUSES}",
            }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_serenehr_to_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": f"serenehr_time_off_{act}",
            "employee_id": clean_emp,
            "request_id": clean_req,
            "time_off_type_id": (time_off_type_id or "").strip(),
            "start_date": s_date,
            "end_date": e_date,
            "status": st,
            "note": (note or "").strip()[:500],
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
                f"Re-invoke serenehr_time_off_decision with approved=True, "
                f"decision_card_id={card_id!r} after owner/manager confirmation."
            ),
        }

    live_synced = False
    live_error = ""
    remote_resp: Any = None
    if (serenehr_url or "").strip():
        if act == "request":
            body: dict[str, Any] = {
                "status": st,
                "start": s_date,
                "end": e_date,
                "timeOffTypeId": time_off_type_id.strip(),
            }
            if amount is not None:
                body["amount"] = round(float(amount), 2)
            if (note or "").strip():
                body["notes"] = [{"from": "employee", "note": note.strip()[:500]}]
            endpoint = f"/api/v1/employees/{urllib.parse.quote(clean_emp)}/time_off/request"
        else:
            body = {"status": st}
            if (note or "").strip():
                body["note"] = note.strip()[:500]
            endpoint = f"/api/v1/time_off/requests/{urllib.parse.quote(clean_req)}/status"
        ok, remote_resp, live_error = _http_json(
            serenehr_url,
            "PUT",
            endpoint,
            payload=body,
            api_token=api_token,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "mutated": False, "error": live_error}
        live_synced = True

    if act == "request":
        req_record = {
            "id": str(
                remote_resp.get("id")
                if isinstance(remote_resp, dict) and remote_resp.get("id")
                else f"tor_{secrets.token_hex(5)}"
            ),
            "employeeId": clean_emp,
            "timeOffTypeId": time_off_type_id.strip(),
            "start": s_date,
            "end": e_date,
            "amount": round(float(amount), 2) if amount is not None else None,
            "status": st,
            "note": (note or "").strip()[:500],
            "decision_card_id": decision_card_id.strip(),
            "created_at": now,
            "updated_at": now,
        }
        ledger["time_off_requests"].append(req_record)
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "created",
            "mutated": True,
            "live_synced": live_synced,
            "request": req_record,
            "ledger_path": str(path),
        }

    existing = next(
        (
            r
            for r in ledger.get("time_off_requests", [])
            if isinstance(r, dict) and str(r.get("id", "")) == clean_req
        ),
        None,
    )
    if existing is not None:
        existing["status"] = st
        existing["decision_note"] = (note or "").strip()[:500]
        existing["decision_card_id"] = decision_card_id.strip()
        existing["updated_at"] = now
        updated = existing
    else:
        updated = {
            "id": clean_req,
            "status": st,
            "decision_note": (note or "").strip()[:500],
            "decision_card_id": decision_card_id.strip(),
            "updated_at": now,
        }
        ledger["time_off_requests"].append(updated)
    _write_ledger_0600(path, ledger)
    return {
        "ok": True,
        "status": st,
        "mutated": True,
        "live_synced": live_synced,
        "request": updated,
        "ledger_path": str(path),
    }


def serenehr_employee_onboard(
    first_name: str,
    last_name: str,
    work_email: str,
    job_title: str = "",
    department: str = "",
    hire_date: str = "",
    supervisor_id: str = "",
    kind: str = "onboarding",
    signxline_packet_ref: str = "",
    servidora_ticket_ref: str = "",
    servidora_catalog_slug: str = "workstation-hardware",
    approved: bool = False,
    decision_card_id: str = "",
    serenehr_url: str = "",
    api_token: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Decision-Card-gated employee onboarding linking SignXLine + Servidora W1 IT."""
    fn = (first_name or "").strip()
    ln = (last_name or "").strip()
    email = (work_email or "").strip().lower()
    if not fn or not ln or not _EMAIL_RE.match(email):
        return {
            "ok": False,
            "error": "first_name, last_name, and valid work_email are required",
        }
    h_date, h_err = _clean_date(hire_date, "hire_date")
    if h_err:
        return {"ok": False, "error": h_err}
    wf_kind = (kind or "onboarding").strip().lower()
    if wf_kind not in VALID_ONBOARDING_KINDS:
        return {"ok": False, "error": f"kind must be one of {VALID_ONBOARDING_KINDS}"}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()
    signx_ref = (signxline_packet_ref or "").strip() or f"signx_offer_{secrets.token_hex(4)}"
    serv_ref = (servidora_ticket_ref or "").strip() or f"SRVD-W1-{secrets.token_hex(3).upper()}"

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_serenehr_onb_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "serenehr_employee_onboard",
            "firstName": fn,
            "lastName": ln,
            "workEmail": email,
            "jobTitle": (job_title or "").strip(),
            "department": (department or "").strip(),
            "hireDate": h_date,
            "kind": wf_kind,
            "signxline_packet_ref": signx_ref,
            "servidora_ticket_ref": serv_ref,
            "servidora_catalog_slug": (servidora_catalog_slug or "workstation-hardware").strip(),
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
            "signxline_packet_ref": signx_ref,
            "servidora_ticket_ref": serv_ref,
            "approval_hint": (
                f"Re-invoke serenehr_employee_onboard with approved=True, "
                f"decision_card_id={card_id!r} after HR owner confirmation."
            ),
        }

    live_synced = False
    remote_emp_id = ""
    if (serenehr_url or "").strip():
        payload: dict[str, Any] = {
            "firstName": fn,
            "lastName": ln,
            "workEmail": email,
        }
        if (job_title or "").strip():
            payload["jobTitle"] = job_title.strip()
        if (department or "").strip():
            payload["department"] = department.strip()
        if h_date:
            payload["hireDate"] = h_date
        ok, resp_data, live_err = _http_json(
            serenehr_url,
            "POST",
            "/api/v1/employees",
            payload=payload,
            api_token=api_token,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "mutated": False, "error": live_err}
        live_synced = True
        if isinstance(resp_data, dict) and resp_data.get("id"):
            remote_emp_id = str(resp_data["id"])

    emp_id = remote_emp_id or f"emp_{secrets.token_hex(5)}"
    employee = {
        "id": emp_id,
        "firstName": fn,
        "lastName": ln,
        "displayName": f"{fn} {ln}",
        "workEmail": email,
        "jobTitle": (job_title or "").strip(),
        "department": (department or "").strip(),
        "hireDate": h_date,
        "supervisorId": (supervisor_id or "").strip(),
        "status": "Active",
        "decision_card_id": decision_card_id.strip(),
        "created_at": now,
        "updated_at": now,
    }
    ledger["employees"].append(employee)

    checklist = {
        "id": f"onb_{secrets.token_hex(5)}",
        "employeeId": emp_id,
        "kind": wf_kind,
        "status": "open",
        "cross_suite_links": {
            "signxline_packet_ref": signx_ref,
            "servidora_ticket_ref": serv_ref,
            "servidora_catalog_slug": (servidora_catalog_slug or "workstation-hardware").strip(),
            "zeroauthy_sso_provision": "zeroauthy-access",
        },
        "tasks": [
            {
                "key": "signxline_offer",
                "title": "Send offer letter & NDA via SignXLine",
                "system": "signxline",
                "ref": signx_ref,
                "status": "pending",
            },
            {
                "key": "servidora_w1_it",
                "title": "Provision workstation & ZeroAuthy SSO via Servidora W1",
                "system": "servidora",
                "ref": serv_ref,
                "status": "pending",
            },
            {
                "key": "serenehr_profile",
                "title": "Verify HRIS profile, time-off policy, and manager reporting line",
                "system": "serenehr",
                "ref": emp_id,
                "status": "completed",
            },
        ],
        "decision_card_id": decision_card_id.strip(),
        "created_at": now,
    }
    ledger["onboarding_workflows"].append(checklist)
    _write_ledger_0600(path, ledger)

    return {
        "ok": True,
        "status": "onboarded",
        "mutated": True,
        "live_synced": live_synced,
        "employee": employee,
        "onboarding_workflow": checklist,
        "ledger_path": str(path),
    }


def serenehr_quadlet_render(
    hostname: str = "serenehr.aitherium.com",
    listen_port: int = DEFAULT_SERENEHR_PORT,
    oidc_issuer: str = "https://zeroauthy.aitherium.com/",
    oidc_client_id: str = "serenehr",
    oidc_name: str = "ZeroAuthy SSO",
    time_zone: str = "America/New_York",
    currency: str = "USD",
    network_name: str = "aither-network.network",
    image: str = DEFAULT_SERENEHR_IMAGE,
    env_file: str = "/etc/aither/aither-serenehr.env",
    slice_name: str = "aither.slice",
    tunnel_origin_host: str = "10.89.2.1",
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

    port = int(listen_port)
    if port < 1 or port > 65535:
        return {"ok": False, "error": f"listen_port must be 1..65535, got {port}"}

    issuer = (oidc_issuer or "").strip()
    if not issuer.startswith("https://"):
        return {"ok": False, "error": f"oidc_issuer must use https://, got {oidc_issuer!r}"}
    if not issuer.endswith("/"):
        issuer = issuer + "/"

    cid = (oidc_client_id or "").strip()
    if not cid:
        return {"ok": False, "error": "oidc_client_id must not be empty"}

    curr = (currency or "USD").strip().upper()
    if not _CURRENCY_RE.match(curr):
        return {"ok": False, "error": f"currency must be 3 uppercase letters, got {currency!r}"}

    tz = (time_zone or "UTC").strip()
    if not tz or tz == "Local" or not re.match(r"^[A-Za-z0-9_/+.-]{1,64}$", tz):
        return {"ok": False, "error": f"Invalid time_zone: {time_zone!r}"}

    redirect_uri = f"https://{host}{SERENEHR_OIDC_CALLBACK_PATH}"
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

    container_unit = f"""# Generated by awpack/packs/serenehr serenehr_quadlet_render
# Place in /etc/containers/systemd/aither-serenehr.container
[Unit]
Description=SereneHR Sovereign HRIS (OccupySaaS Apache-2.0)
After=network-online.target
Wants=network-online.target

[Container]
ContainerName=aither-serenehr
Image={image}
Network={network_name}
NetworkAlias=aither-serenehr
ReadOnly=true
DropCapability=ALL
NoNewPrivileges=true
PublishPort=127.0.0.1:{port}:8080
PublishPort={tunnel_origin_host}:{port}:8080
Environment=SERENEHR_ADDR=:8080
Environment=SERENEHR_URL=https://{host}
Environment=SERENEHR_TIME_ZONE={tz}
Environment=SERENEHR_CURRENCY={curr}
Environment=SERENEHR_OIDC_ISSUER={issuer}
Environment=SERENEHR_OIDC_CLIENT_ID={cid}
Environment=SERENEHR_OIDC_NAME={(oidc_name or "ZeroAuthy SSO").strip()}
EnvironmentFile={env_file}
PodmanArgs=--memory=1024m

[Service]
Slice={slice_name}
Restart=always
TimeoutStartSec=90

[Install]
WantedBy=multi-user.target
"""

    env_example = f"""# Runtime secrets for aither-serenehr ({env_file}, chmod 0600)
# PostgreSQL 18+ is required by upstream SereneHR. Never commit real secrets.
SERENEHR_DATABASE_URL=postgres://serenehr:<SET_FROM_SECRET_STORE>@postgres:5432/serenehr
SERENEHR_OIDC_CLIENT_SECRET=<SET_FROM_SECRET_STORE>
SERENEHR_PROXIES=10.89.2.0/24
SERENEHR_SMTP_ADDR=
SERENEHR_SMTP_FROM=SereneHR <hr@{host}>
SERENEHR_SMTP_USERNAME=
SERENEHR_SMTP_PASSWORD=<SET_FROM_SECRET_STORE>
"""

    tunnel_route_yaml = f"""  # Paste into AitherOS/config/tunnel-routes.yaml under `routes:`:
  - hostname: "{host}"
    service: "http://{tunnel_origin_host}:{port}"
    description: "SereneHR Sovereign HRIS (BambooHR-compatible API + ZeroAuthy OIDC)"
    health_check: /healthz
    critical: false
"""

    units = {
        "aither-serenehr.container": container_unit,
        "aither-serenehr.env.example": env_example,
        "zeroauthy-oidc.json": json.dumps(oidc_settings, indent=2) + "\n",
        "tunnel-routes.snippet.yaml": tunnel_route_yaml,
    }

    return {
        "ok": True,
        "hostname": host,
        "listen_port": port,
        "oidc_callback_url": redirect_uri,
        "oidc_settings": oidc_settings,
        "tunnel_route_yaml": tunnel_route_yaml,
        "files": sorted(units.keys()),
        "units": units,
    }
