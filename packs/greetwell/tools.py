"""Decision-Card-gated Greetwell (Intercom-compatible) support tools.

Zero external dependencies (Python stdlib only). Covers Greetwell's
Intercom-compatible customer support surface:
- `GET /conversations` and `GET /conversations/{id}`
- `POST /conversations/{id}/reply` (customer reply or internal note)
- `POST /tickets` + cross-suite escalation to Servidora ITSM or Gidora Issues
- `GET /articles` (Help Center search + Sophidora KB sync linkage)
- `GET/PUT /api/greetwell/1/widget` (website chat widget & visitor config)
- `GET/POST /tags`, `GET /segments`, `POST /conversations/{id}/tags`

Security invariants:
- Every mutation fails closed behind an explicit Decision Card gate
  (`approved=True` + non-empty `decision_card_id`) and persists to a `0600`
  local sovereign ledger (`0700` parent dir).
- Live HTTP calls enforce HTTPS-only URLs, reject embedded credentials,
  validate literal AND DNS-resolved IPs against private/loopback/link-local/
  multicast/unspecified/reserved ranges, disable HTTP redirects
  (`_NoRedirectHandler`), cap responses at 2 MiB, strictly validate path
  segments, and redact secrets from errors.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,120}$")
_TAG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,47}$")
_ORIGIN_RE = re.compile(r"^https://[a-zA-Z0-9.-]+(?::\d{1,5})?$")
_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

VALID_CONV_STATES = ("open", "snoozed", "closed")
VALID_REPLY_TYPES = ("comment", "note")
VALID_ESCALATION_TARGETS = ("servidora", "gidora")
VALID_PRIORITIES = ("low", "medium", "high", "urgent")
VALID_TAG_ACTIONS = ("list_tags", "list_segments", "create_tag", "attach_tag")
_DISALLOWED_HOSTS = frozenset(
    {"metadata.google.internal", "metadata.goog", "instance-data", "localhost", "0.0.0.0", "::1"}
)
_DISALLOWED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".metadata.google.internal",
    ".metadata.goog",
    ".instance-data",
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so credentials never pivot to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for Greetwell API requests",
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


def _check_ip_allowed(raw_ip: str) -> tuple[bool, str]:
    ip = ipaddress.ip_address(raw_ip)
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    ):
        return False, f"Refused disallowed Greetwell address: {ip}"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return False, f"Refused CGNAT Greetwell address: {ip}"
    return True, ""


def _validate_base_url(greetwell_url: str) -> tuple[bool, str, str]:
    base = (greetwell_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        return False, "", "greetwell_url must be a valid https:// URL"
    if parsed.username or parsed.password:
        return False, "", "greetwell_url must not contain embedded credentials"
    host = parsed.hostname.strip().lower().strip("[]").rstrip(".")
    if not host or host in _DISALLOWED_HOSTS or any(host.endswith(s) for s in _DISALLOWED_SUFFIXES):
        return False, "", f"Refused disallowed Greetwell host: {host}"
    if re.fullmatch(r"\d+", host) or re.fullmatch(r"0x[0-9a-f]+", host):
        return False, "", f"Refused numeric Greetwell host: {host}"
    try:
        ok_ip, ip_err = _check_ip_allowed(host)
        if not ok_ip:
            return False, "", ip_err
        return True, base, ""
    except ValueError:
        logger.debug("Greetwell host %s is a hostname; resolving via DNS", host)
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, "", f"DNS resolution failed for Greetwell host {host}: {exc}"
    if not infos:
        return False, "", f"Greetwell host resolved to no addresses: {host}"
    for info in infos:
        addr = str(info[4][0])
        ok_ip, ip_err = _check_ip_allowed(addr)
        if not ok_ip:
            return False, "", ip_err
    return True, base, ""


def _auth_headers() -> tuple[dict[str, str], str, str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "awpack-greetwell/0.1.0",
    }
    raw_token = (
        os.environ.get("GREETWELL_API_TOKEN")
        or os.environ.get("INTERCOM_ACCESS_TOKEN")
        or ""
    )
    if _CTRL_RE.search(raw_token):
        return headers, "", "Malformed GREETWELL_API_TOKEN: control characters are disallowed"
    token = raw_token.strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers, token, ""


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

    headers, token, tok_err = _auth_headers()
    if tok_err:
        return False, None, tok_err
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
                return False, None, "Greetwell response exceeded 2 MiB size limit"
            if not raw:
                return True, {}, ""
            return True, json.loads(raw.decode("utf-8", errors="replace")), ""
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return False, None, _redact_secret(str(exc), token)


def _resolve_ledger(ledger_path: str = "") -> Path:
    path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "greetwell" / "greetwell_inbox.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _default_ledger() -> dict[str, Any]:
    return {
        "conversations": [],
        "tickets": [],
        "articles": [],
        "tags": [
            {"id": "tag_vip", "name": "vip"},
            {"id": "tag_billing", "name": "billing"},
            {"id": "tag_incident", "name": "incident"},
        ],
        "segments": [
            {"id": "seg_enterprise", "name": "Enterprise Accounts", "count": 0},
            {"id": "seg_onboarding", "name": "Active Onboarding", "count": 0},
        ],
        "widget": {
            "enabled": True,
            "workspace_title": "Support",
            "welcome_message": "How can we help today?",
            "allowed_origins": [],
            "require_identity_verification": True,
            "sophidora_kb_space": "SUPPORT",
        },
        "pending_cards": [],
    }


def _read_ledger(path: Path) -> dict[str, Any]:
    default = _default_ledger()
    if not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            for key, val in default.items():
                if key not in data:
                    data[key] = dict(val) if isinstance(val, dict) else list(val)
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read Greetwell ledger %s: %s", path, exc)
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


def greetwell_list_conversations(
    state: str = "",
    assignee: str = "",
    tag: str = "",
    query: str = "",
    limit: int = 50,
    greetwell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """List and filter Greetwell shared-inbox conversations or local 0600 ledger."""
    st = (state or "").strip().lower()
    if st and st not in VALID_CONV_STATES:
        return {"ok": False, "error": f"state must be one of {VALID_CONV_STATES}"}
    lim = max(1, min(200, int(limit)))

    if (greetwell_url or "").strip():
        params: dict[str, Any] = {"per_page": lim}
        if st:
            params["state"] = st
        if (assignee or "").strip():
            params["assignee"] = assignee.strip()
        if (tag or "").strip():
            params["tag"] = tag.strip()
        if (query or "").strip():
            params["q"] = query.strip()
        endpoint = f"/conversations?{urllib.parse.urlencode(params)}"
        ok, data, err = _http_json(greetwell_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        rows = data.get("conversations", []) if isinstance(data, dict) else []
        return {
            "ok": True,
            "source": "live",
            "endpoint": endpoint,
            "count": len(rows[:lim]),
            "conversations": rows[:lim],
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    asg = (assignee or "").strip().lower()
    tg = (tag or "").strip().lower()
    q = (query or "").strip().lower()

    matched: list[dict[str, Any]] = []
    for conv in ledger.get("conversations", []):
        if not isinstance(conv, dict):
            continue
        if st and str(conv.get("state", "")).lower() != st:
            continue
        if asg and str(conv.get("assignee", "")).lower() != asg:
            continue
        tags_lower = [str(t).lower() for t in (conv.get("tags") or [])]
        if tg and tg not in tags_lower:
            continue
        if q:
            hay = " ".join(
                [
                    str(conv.get("id", "")),
                    str(conv.get("subject", "")),
                    str(conv.get("customer_email", "")),
                    str(conv.get("preview", "")),
                ]
            ).lower()
            if q not in hay:
                continue
        matched.append(conv)

    matched.sort(key=lambda c: str(c.get("updated_at", "")), reverse=True)
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "count": len(matched[:lim]),
        "conversations": matched[:lim],
    }


def greetwell_get_conversation(
    conversation_id: str,
    greetwell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Fetch a single Greetwell conversation thread and its message parts."""
    cid, cid_err = _clean_segment(conversation_id, "conversation_id")
    if cid_err:
        return {"ok": False, "error": cid_err}

    if (greetwell_url or "").strip():
        endpoint = f"/conversations/{urllib.parse.quote(cid, safe='')}"
        ok, data, err = _http_json(greetwell_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        return {
            "ok": True,
            "source": "live",
            "endpoint": endpoint,
            "conversation": data,
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    found = next(
        (
            c
            for c in ledger.get("conversations", [])
            if isinstance(c, dict) and str(c.get("id", "")) == cid
        ),
        None,
    )
    if found is None:
        return {"ok": False, "source": "local_ledger", "error": f"Conversation not found: {cid}"}
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "conversation": found,
    }


def greetwell_reply_conversation(
    conversation_id: str,
    body: str,
    message_type: str = "comment",
    author: str = "support-agent",
    state: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    greetwell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Post a customer reply or internal note behind a fail-closed Decision Card gate."""
    cid, cid_err = _clean_segment(conversation_id, "conversation_id")
    if cid_err:
        return {"ok": False, "error": cid_err}
    clean_body = (body or "").strip()
    if len(clean_body) < 2:
        return {"ok": False, "error": "body must be at least 2 characters"}
    mtype = (message_type or "comment").strip().lower()
    if mtype not in VALID_REPLY_TYPES:
        return {"ok": False, "error": f"message_type must be one of {VALID_REPLY_TYPES}"}
    st = (state or "").strip().lower()
    if st and st not in VALID_CONV_STATES:
        return {"ok": False, "error": f"state must be one of {VALID_CONV_STATES}"}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_greetwell_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "greetwell_reply_conversation",
            "conversation_id": cid,
            "message_type": mtype,
            "body_preview": clean_body[:160],
            "state": st or "unchanged",
            "created_at": now,
        }
        ledger["pending_cards"].append(proposal)
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "conversation_id": cid,
            "mutated": False,
            "approval_hint": (
                "Re-invoke greetwell_reply_conversation with approved=True, "
                f"decision_card_id={card_id!r} after owner confirmation."
            ),
        }

    live_result: Any = None
    if (greetwell_url or "").strip():
        endpoint = f"/conversations/{urllib.parse.quote(cid, safe='')}/reply"
        payload: dict[str, Any] = {
            "message_type": mtype,
            "type": "admin",
            "body": clean_body,
        }
        if st:
            payload["state"] = st
        ok_live, live_data, live_err = _http_json(
            greetwell_url, "POST", endpoint, payload=payload, timeout_s=timeout_s
        )
        if not ok_live:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": live_err}
        live_result = live_data

    convs = ledger["conversations"]
    existing = next(
        (c for c in convs if isinstance(c, dict) and str(c.get("id", "")) == cid),
        None,
    )
    part = {
        "id": f"part_{secrets.token_hex(5)}",
        "message_type": mtype,
        "author": (author or "support-agent").strip(),
        "body": clean_body,
        "decision_card_id": decision_card_id.strip(),
        "created_at": now,
    }
    if existing is None:
        existing = {
            "id": cid,
            "subject": clean_body[:80],
            "state": st or "open",
            "assignee": (author or "support-agent").strip(),
            "tags": [],
            "parts": [part],
            "preview": clean_body[:140],
            "created_at": now,
            "updated_at": now,
        }
        convs.append(existing)
    else:
        existing.setdefault("parts", []).append(part)
        existing["preview"] = clean_body[:140]
        if st:
            existing["state"] = st
        existing["updated_at"] = now

    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": "replied",
        "mutated": True,
        "conversation_id": cid,
        "part": part,
        "ledger_path": str(path),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out


def greetwell_escalate_ticket(
    title: str,
    conversation_id: str = "",
    target_system: str = "servidora",
    priority: str = "high",
    description: str = "",
    project_or_table: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    greetwell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Create a Greetwell ticket and escalate to Servidora ITSM or Gidora Issues."""
    clean_title = (title or "").strip()
    if len(clean_title) < 3:
        return {"ok": False, "error": "title must be at least 3 characters"}
    target = (target_system or "servidora").strip().lower()
    if target not in VALID_ESCALATION_TARGETS:
        return {"ok": False, "error": f"target_system must be one of {VALID_ESCALATION_TARGETS}"}
    prio = (priority or "high").strip().lower()
    if prio not in VALID_PRIORITIES:
        return {"ok": False, "error": f"priority must be one of {VALID_PRIORITIES}"}

    clean_cid = ""
    if (conversation_id or "").strip():
        clean_cid, cid_err = _clean_segment(conversation_id, "conversation_id")
        if cid_err:
            return {"ok": False, "error": cid_err}

    dest_ref = (project_or_table or ("incident" if target == "servidora" else "SUP")).strip()
    dest_clean, dest_err = _clean_segment(dest_ref, "project_or_table")
    if dest_err:
        return {"ok": False, "error": dest_err}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_gwesc_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "greetwell_escalate_ticket",
            "title": clean_title,
            "conversation_id": clean_cid,
            "target_system": target,
            "destination": dest_clean,
            "priority": prio,
            "created_at": now,
        }
        ledger["pending_cards"].append(proposal)
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "target_system": target,
            "mutated": False,
            "approval_hint": (
                "Re-invoke greetwell_escalate_ticket with approved=True, "
                f"decision_card_id={card_id!r} after owner confirmation."
            ),
        }

    target_endpoint = (
        f"/api/now/table/{urllib.parse.quote(dest_clean, safe='')}"
        if target == "servidora"
        else "/rest/api/3/issue"
    )
    live_result: Any = None
    if (greetwell_url or "").strip():
        payload = {
            "title": clean_title,
            "description": (description or "").strip(),
            "priority": prio,
            "conversation_id": clean_cid,
            "escalation": {
                "target_system": target,
                "destination": dest_clean,
                "endpoint": target_endpoint,
            },
        }
        ok_live, live_data, live_err = _http_json(
            greetwell_url, "POST", "/tickets", payload=payload, timeout_s=timeout_s
        )
        if not ok_live:
            return {"ok": False, "source": "live", "endpoint": "/tickets", "error": live_err}
        live_result = live_data

    ticket = {
        "id": f"gwt_{secrets.token_hex(5)}",
        "title": clean_title,
        "description": (description or "").strip(),
        "conversation_id": clean_cid,
        "priority": prio,
        "target_system": target,
        "destination": dest_clean,
        "target_endpoint": target_endpoint,
        "status": "escalated",
        "decision_card_id": decision_card_id.strip(),
        "created_at": now,
    }
    ledger["tickets"].append(ticket)
    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": "escalated",
        "mutated": True,
        "ticket": ticket,
        "ledger_path": str(path),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out


def greetwell_help_center_search(
    query: str = "",
    collection: str = "",
    sync_sophidora_space: str = "",
    limit: int = 20,
    greetwell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Search Help Center articles and return Sophidora KB sync metadata."""
    lim = max(1, min(100, int(limit)))
    q = (query or "").strip()
    col = (collection or "").strip()
    sp = (sync_sophidora_space or "").strip()
    if sp:
        sp, sp_err = _clean_segment(sp, "sync_sophidora_space")
        if sp_err:
            return {"ok": False, "error": sp_err}

    if (greetwell_url or "").strip():
        params: dict[str, Any] = {"per_page": lim}
        if q:
            params["phrase"] = q
        if col:
            params["collection"] = col
        endpoint = f"/articles?{urllib.parse.urlencode(params)}"
        ok, data, err = _http_json(greetwell_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        raw = data.get("data", data.get("articles", [])) if isinstance(data, dict) else []
        rows = raw if isinstance(raw, list) else []
        return {
            "ok": True,
            "source": "live",
            "endpoint": endpoint,
            "sophidora_sync": {
                "space_id": sp or "SUPPORT",
                "endpoint": "/wiki/api/v2/pages",
            },
            "count": len(rows[:lim]),
            "articles": rows[:lim],
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    ql = q.lower()
    coll = col.lower()
    matched = []
    for art in ledger.get("articles", []):
        if not isinstance(art, dict):
            continue
        if coll and str(art.get("collection", "")).lower() != coll:
            continue
        if ql:
            hay = f"{art.get('title', '')} {art.get('body', '')}".lower()
            if ql not in hay:
                continue
        matched.append(art)
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "sophidora_sync": {
            "space_id": sp or ledger.get("widget", {}).get("sophidora_kb_space", "SUPPORT"),
            "endpoint": "/wiki/api/v2/pages",
        },
        "count": len(matched[:lim]),
        "articles": matched[:lim],
    }


def greetwell_widget_config(
    action: str = "get",
    workspace_title: str = "",
    welcome_message: str = "",
    allowed_origins: list[str] | None = None,
    require_identity_verification: bool | None = None,
    sophidora_kb_space: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    greetwell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Read or Decision-Card-gated update of Greetwell website chat widget settings."""
    act = (action or "get").strip().lower()
    if act not in ("get", "update"):
        return {"ok": False, "error": "action must be 'get' or 'update'"}

    if act == "get":
        if (greetwell_url or "").strip():
            endpoint = "/api/greetwell/1/widget"
            ok, data, err = _http_json(greetwell_url, "GET", endpoint, timeout_s=timeout_s)
            if not ok:
                return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
            return {"ok": True, "source": "live", "endpoint": endpoint, "widget": data}
        path = _resolve_ledger(ledger_path)
        ledger = _read_ledger(path)
        return {
            "ok": True,
            "source": "local_ledger",
            "ledger_path": str(path),
            "widget": ledger["widget"],
        }

    clean_origins: list[str] | None = None
    if allowed_origins is not None:
        clean_origins = []
        for orig in allowed_origins:
            o = str(orig or "").strip().rstrip("/")
            if not _ORIGIN_RE.match(o):
                return {
                    "ok": False,
                    "error": f"allowed_origins entry must be https:// origin: {o!r}",
                }
            clean_origins.append(o)

    clean_space = ""
    if (sophidora_kb_space or "").strip():
        clean_space, sp_err = _clean_segment(sophidora_kb_space, "sophidora_kb_space")
        if sp_err:
            return {"ok": False, "error": sp_err}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_gwwidget_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "greetwell_widget_config",
            "workspace_title": (workspace_title or "").strip(),
            "allowed_origins": clean_origins,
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
        }

    widget = dict(ledger["widget"])
    if (workspace_title or "").strip():
        widget["workspace_title"] = workspace_title.strip()[:80]
    if (welcome_message or "").strip():
        widget["welcome_message"] = welcome_message.strip()[:240]
    if clean_origins is not None:
        widget["allowed_origins"] = sorted(set(clean_origins))
    if require_identity_verification is not None:
        widget["require_identity_verification"] = bool(require_identity_verification)
    if clean_space:
        widget["sophidora_kb_space"] = clean_space
    widget["decision_card_id"] = decision_card_id.strip()
    widget["updated_at"] = now

    live_result: Any = None
    if (greetwell_url or "").strip():
        endpoint = "/api/greetwell/1/widget"
        ok_live, live_data, live_err = _http_json(
            greetwell_url, "PUT", endpoint, payload=widget, timeout_s=timeout_s
        )
        if not ok_live:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": live_err}
        live_result = live_data

    ledger["widget"] = widget
    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": "updated",
        "mutated": True,
        "widget": widget,
        "ledger_path": str(path),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out


def greetwell_manage_tags_segments(
    action: str = "list_tags",
    tag_name: str = "",
    conversation_id: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    greetwell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """List Greetwell tags/segments or create/attach tags behind a Decision Card gate."""
    act = (action or "list_tags").strip().lower()
    if act not in VALID_TAG_ACTIONS:
        return {"ok": False, "error": f"action must be one of {VALID_TAG_ACTIONS}"}

    if act in ("list_tags", "list_segments"):
        endpoint = "/tags" if act == "list_tags" else "/segments"
        key = "tags" if act == "list_tags" else "segments"
        if (greetwell_url or "").strip():
            ok, data, err = _http_json(greetwell_url, "GET", endpoint, timeout_s=timeout_s)
            if not ok:
                return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
            rows = data.get("data", data.get(key, [])) if isinstance(data, dict) else []
            return {
                "ok": True,
                "source": "live",
                "endpoint": endpoint,
                "count": len(rows),
                key: rows,
            }
        path = _resolve_ledger(ledger_path)
        ledger = _read_ledger(path)
        rows = list(ledger.get(key, []))
        return {
            "ok": True,
            "source": "local_ledger",
            "ledger_path": str(path),
            "count": len(rows),
            key: rows,
        }

    clean_tag = (tag_name or "").strip()
    if not _TAG_RE.match(clean_tag):
        return {"ok": False, "error": f"Invalid tag_name: {tag_name!r}"}

    clean_cid = ""
    if act == "attach_tag":
        clean_cid, cid_err = _clean_segment(conversation_id, "conversation_id")
        if cid_err:
            return {"ok": False, "error": cid_err}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_gwtag_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": act,
            "tag_name": clean_tag,
            "conversation_id": clean_cid,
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
        }

    live_result: Any = None
    if (greetwell_url or "").strip():
        if act == "create_tag":
            endpoint = "/tags"
            payload: dict[str, Any] = {"name": clean_tag}
        else:
            endpoint = f"/conversations/{urllib.parse.quote(clean_cid, safe='')}/tags"
            payload = {"name": clean_tag}
        ok_live, live_data, live_err = _http_json(
            greetwell_url, "POST", endpoint, payload=payload, timeout_s=timeout_s
        )
        if not ok_live:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": live_err}
        live_result = live_data

    existing_tag = next(
        (
            t
            for t in ledger["tags"]
            if isinstance(t, dict) and str(t.get("name", "")).lower() == clean_tag.lower()
        ),
        None,
    )
    if existing_tag is None:
        existing_tag = {
            "id": f"tag_{secrets.token_hex(4)}",
            "name": clean_tag,
            "decision_card_id": decision_card_id.strip(),
            "created_at": now,
        }
        ledger["tags"].append(existing_tag)

    if act == "attach_tag":
        conv = next(
            (
                c
                for c in ledger["conversations"]
                if isinstance(c, dict) and c.get("id") == clean_cid
            ),
            None,
        )
        if conv is None:
            return {
                "ok": False,
                "source": "local_ledger",
                "error": f"Conversation not found: {clean_cid}",
            }
        tags = list(conv.get("tags") or [])
        if clean_tag.lower() not in [str(x).lower() for x in tags]:
            tags.append(clean_tag)
            conv["tags"] = tags
            conv["updated_at"] = now

    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": act,
        "mutated": True,
        "tag": existing_tag,
        "ledger_path": str(path),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out
