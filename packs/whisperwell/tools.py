"""Decision-Card-gated Whisperwell (Zulip /api/v1/*) tools & Quadlet templates.

Zero external dependencies (Python stdlib only). Wire-compatible with:
- AitherOS/services/communication/AitherRelayZulip.py
- cloudflare/openaw-app/src/workspace-whisperwell.js
- Self-hosted Whisperwell and upstream Zulip servers (Apache-2.0)

Security invariants:
- Every mutating tool (`whisperwell_send_message`, `whisperwell_broadcast`,
  `whisperwell_create_stream`) fails closed behind an explicit Decision Card
  gate (`approved=True` + non-empty `decision_card_id`) and persists to a 0600
  local sovereign ledger.
- Live HTTP calls enforce HTTPS-only URLs, reject embedded credentials, block
  loopback/RFC1918/link-local/CGNAT/ULA/IPv4-mapped-IPv6/cloud-metadata hosts,
  disable HTTP redirects (`_NoRedirect`), enforce a 2 MiB body cap, sanitize
  CR/LF headers, and redact secrets from all error messages.
- `whisperwell_quadlet_render` emits placeholder secret references only.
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

DEFAULT_WHISPERWELL_IMAGE = "ghcr.io/aitherium/aither-relay-zulip:latest"
DEFAULT_WHISPERWELL_PORT = 8215
WHISPERWELL_OIDC_CALLBACK_PATH = "/auth/oidc/zeroauthy/callback"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_CONTENT_LEN = 10_000
MAX_TOPIC_LEN = 120
MAX_STREAM_LEN = 64

_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+$")
_STREAM_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP 3xx redirects so API credentials never pivot origins."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for Whisperwell API requests",
            headers,
            fp,
        )


def _strip_ctrl(raw: str) -> str:
    return _CTRL_RE.sub("", str(raw or "")).strip()


def _redact_secret(text: str, secret: str = "") -> str:
    out = str(text or "")
    if secret:
        out = out.replace(secret, "[REDACTED]")
    out = re.sub(r"(?i)(Bearer\s+|Basic\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", out)
    return out[:300]


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_blocked_ip(ip.ipv4_mapped)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return True
    return False


def _is_blocked_host(hostname: str) -> bool:
    host = (hostname or "").strip().lower().strip("[]").rstrip(".")
    if not host:
        return True
    if host in (
        "localhost",
        "0.0.0.0",
        "::1",
        "::",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    ):
        return True
    for suffix in (
        ".local",
        ".internal",
        ".localhost",
        ".metadata.google.internal",
        ".metadata.goog",
        ".instance-data",
    ):
        if host.endswith(suffix):
            return True
    if re.fullmatch(r"\d+", host) or re.fullmatch(r"0x[0-9a-f]+", host):
        return True
    if "::ffff:" in host or host.startswith("0:0:0:0:0:ffff:"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return _is_blocked_ip(ip)
    except ValueError:
        return False


def _validate_base_url(server_url: str) -> tuple[bool, str, str]:
    base = _strip_ctrl(server_url).rstrip("/")
    if not base or len(base) > 300:
        return False, "", "server_url must be a valid https:// URL"
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        return False, "", "server_url must be a valid https:// URL"
    if parsed.username or parsed.password:
        return False, "", "server_url must not contain embedded credentials"
    if _is_blocked_host(parsed.hostname):
        return False, "", f"Refused disallowed Whisperwell host: {parsed.hostname}"
    return True, base, ""


def _auth_headers(email: str = "", api_key: str = "") -> tuple[dict[str, str], str]:
    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "awpack-whisperwell/0.1.0",
    }
    key = _strip_ctrl(
        api_key
        or os.environ.get("WHISPERWELL_API_KEY")
        or os.environ.get("ZULIP_API_KEY")
        or ""
    )
    user = _strip_ctrl(
        email
        or os.environ.get("WHISPERWELL_EMAIL")
        or os.environ.get("ZULIP_EMAIL")
        or ""
    )
    if key and user:
        raw = base64.b64encode(f"{user}:{key}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {raw}"
    elif key:
        headers["Authorization"] = f"Bearer {key}"
    return headers, key


def _http_zulip_json(
    method: str,
    server_url: str,
    api_path: str,
    *,
    query: dict[str, Any] | None = None,
    form_data: dict[str, Any] | None = None,
    email: str = "",
    api_key: str = "",
    timeout_s: float = 8.0,
) -> tuple[bool, int, dict[str, Any], str]:
    ok, base, err = _validate_base_url(server_url)
    if not ok:
        return False, 0, {}, err

    url = f"{base}{api_path}"
    if query:
        qs = urllib.parse.urlencode(
            {k: str(v) for k, v in query.items() if v is not None and v != ""}
        )
        if qs:
            url = f"{url}?{qs}"

    headers, secret = _auth_headers(email=email, api_key=api_key)
    data_bytes: bytes | None = None
    if form_data is not None:
        encoded = urllib.parse.urlencode(
            {k: str(v) for k, v in form_data.items() if v is not None}
        ).encode("utf-8")
        data_bytes = encoded
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=max(1.0, float(timeout_s))) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return False, 502, {}, "Upstream response exceeded 2 MiB limit"
            text = raw.decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text) if text.strip() else {}
            except ValueError:
                return False, int(resp.status), {}, "Upstream returned non-JSON body"
            if not isinstance(parsed, dict):
                return False, int(resp.status), {}, "Upstream JSON root must be an object"
            return True, int(resp.status), parsed, ""
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(4096).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return False, int(exc.code), {}, _redact_secret(
            f"HTTP {exc.code}: {exc.reason} {body}".strip(), secret
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, 0, {}, _redact_secret(str(exc), secret)


def _resolve_ledger(ledger_path: str = "") -> Path:
    path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "whisperwell" / "whisperwell_ledger.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _read_ledger(path: Path) -> dict[str, Any]:
    default_data: dict[str, Any] = {
        "streams": [
            {"stream_id": 1, "name": "general", "description": "General team chat"},
            {"stream_id": 2, "name": "ops", "description": "Operations and incident triage"},
        ],
        "messages": [],
        "pending_cards": [],
    }
    if not path.is_file():
        return default_data
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            data.setdefault("streams", default_data["streams"])
            data.setdefault("messages", [])
            data.setdefault("pending_cards", [])
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read Whisperwell ledger %s: %s", path, exc)
    return default_data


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


def _clean_stream_name(raw: str) -> tuple[str, str]:
    val = _strip_ctrl(raw).lstrip("#&").strip()
    if not val or len(val) > MAX_STREAM_LEN or not _STREAM_RE.match(val):
        return "", f"Invalid stream name: {raw!r}"
    return val, ""


def whisperwell_list_streams(
    stream_id: int = 0,
    include_topics: bool = False,
    server_url: str = "",
    email: str = "",
    api_key: str = "",
    ledger_path: str = "",
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """List subscribed Whisperwell/Zulip streams and optional topics."""
    live_url = _strip_ctrl(server_url or os.environ.get("WHISPERWELL_URL") or "")
    if live_url:
        ok, status, data, err = _http_zulip_json(
            "GET",
            live_url,
            "/api/v1/users/me/subscriptions",
            email=email,
            api_key=api_key,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "status": status, "error": err}
        subs = data.get("subscriptions", [])
        out: dict[str, Any] = {
            "ok": True,
            "source": "live",
            "count": len(subs),
            "streams": subs,
        }
        if include_topics and int(stream_id) > 0:
            t_ok, t_status, t_data, t_err = _http_zulip_json(
                "GET",
                live_url,
                f"/api/v1/users/me/{int(stream_id)}/topics",
                email=email,
                api_key=api_key,
                timeout_s=timeout_s,
            )
            if not t_ok:
                return {"ok": False, "source": "live", "status": t_status, "error": t_err}
            out["topics"] = t_data.get("topics", [])
        return out

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    streams = list(ledger.get("streams", []))
    res: dict[str, Any] = {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "count": len(streams),
        "streams": streams,
    }
    if include_topics:
        target_name = ""
        if int(stream_id) > 0:
            for st in streams:
                if int(st.get("stream_id", 0)) == int(stream_id):
                    target_name = str(st.get("name", "")).lower()
                    break
        topics_seen: dict[str, int] = {}
        for msg in ledger.get("messages", []):
            if not isinstance(msg, dict):
                continue
            if target_name and str(msg.get("stream", "")).lower() != target_name:
                continue
            tp = str(msg.get("topic") or "(no topic)")
            topics_seen[tp] = max(topics_seen.get(tp, 0), int(msg.get("id", 0)))
        res["topics"] = [
            {"name": k, "max_id": v}
            for k, v in sorted(topics_seen.items(), key=lambda kv: kv[1], reverse=True)
        ]
    return res


def whisperwell_read_messages(
    stream: str = "",
    topic: str = "",
    sender: str = "",
    query: str = "",
    limit: int = 50,
    anchor: str = "newest",
    server_url: str = "",
    email: str = "",
    api_key: str = "",
    ledger_path: str = "",
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Read or search Whisperwell/Zulip messages using Zulip narrow filters."""
    lim = max(1, min(200, int(limit)))
    narrow: list[dict[str, str]] = []
    clean_stream = ""
    if (stream or "").strip():
        clean_stream, serr = _clean_stream_name(stream)
        if serr:
            return {"ok": False, "error": serr}
        narrow.append({"operator": "stream", "operand": clean_stream})
    clean_topic = _strip_ctrl(topic)[:MAX_TOPIC_LEN]
    if clean_topic:
        narrow.append({"operator": "topic", "operand": clean_topic})
    clean_sender = _strip_ctrl(sender)
    if clean_sender:
        narrow.append({"operator": "sender", "operand": clean_sender})
    clean_query = _strip_ctrl(query)
    if clean_query:
        narrow.append({"operator": "search", "operand": clean_query})

    live_url = _strip_ctrl(server_url or os.environ.get("WHISPERWELL_URL") or "")
    if live_url:
        q_params: dict[str, Any] = {
            "anchor": _strip_ctrl(anchor) or "newest",
            "num_before": lim,
            "num_after": 0,
        }
        if narrow:
            q_params["narrow"] = json.dumps(narrow)
        ok, status, data, err = _http_zulip_json(
            "GET",
            live_url,
            "/api/v1/messages",
            query=q_params,
            email=email,
            api_key=api_key,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "status": status, "error": err}
        msgs = list(data.get("messages", []))[:lim]
        return {"ok": True, "source": "live", "count": len(msgs), "messages": msgs}

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    matched: list[dict[str, Any]] = []
    for item in ledger.get("messages", []):
        if not isinstance(item, dict):
            continue
        if clean_stream and str(item.get("stream", "")).lower() != clean_stream.lower():
            continue
        if clean_topic and str(item.get("topic", "")).lower() != clean_topic.lower():
            continue
        if clean_sender and str(item.get("sender", "")).lower() != clean_sender.lower():
            continue
        if clean_query:
            hay = f"{item.get('topic', '')} {item.get('content', '')}".lower()
            if clean_query.lower() not in hay:
                continue
        matched.append(item)
    sliced = matched[-lim:]
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "count": len(sliced),
        "messages": sliced,
    }


def whisperwell_send_message(
    to: str,
    content: str,
    topic: str = "(no topic)",
    msg_type: str = "stream",
    approved: bool = False,
    decision_card_id: str = "",
    server_url: str = "",
    email: str = "",
    api_key: str = "",
    ledger_path: str = "",
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Send a stream or direct message behind a fail-closed Decision Card gate."""
    kind = _strip_ctrl(msg_type).lower()
    if kind in ("channel", "stream"):
        kind = "stream"
    elif kind in ("direct", "private"):
        kind = "direct"
    else:
        return {"ok": False, "error": "msg_type must be 'stream' or 'direct'"}

    body = (content or "").strip()
    if not body or len(body) > MAX_CONTENT_LEN:
        return {"ok": False, "error": "content must be 1..10000 characters"}

    target = _strip_ctrl(to)
    if kind == "stream":
        target, serr = _clean_stream_name(target)
        if serr:
            return {"ok": False, "error": serr}
    elif not target:
        return {"ok": False, "error": "Direct message recipient 'to' must not be empty"}

    clean_topic = _strip_ctrl(topic)[:MAX_TOPIC_LEN] or "(no topic)"
    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not _strip_ctrl(decision_card_id):
        card_id = f"dc_ww_send_{secrets.token_hex(5)}"
        ledger["pending_cards"].append(
            {
                "card_id": card_id,
                "action": "whisperwell_send_message",
                "msg_type": kind,
                "to": target,
                "topic": clean_topic if kind == "stream" else "",
                "content_preview": body[:200],
                "created_at": now,
            }
        )
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "mutated": False,
            "approval_hint": (
                "Re-invoke whisperwell_send_message with approved=True and "
                f"decision_card_id={card_id!r} after owner confirmation."
            ),
        }

    live_url = _strip_ctrl(server_url or os.environ.get("WHISPERWELL_URL") or "")
    if live_url:
        form: dict[str, Any] = {
            "type": kind,
            "to": target if kind == "stream" else json.dumps([target]),
            "content": body,
        }
        if kind == "stream":
            form["topic"] = clean_topic
        ok, status, data, err = _http_zulip_json(
            "POST",
            live_url,
            "/api/v1/messages",
            form_data=form,
            email=email,
            api_key=api_key,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "status": status, "error": err}
        return {
            "ok": True,
            "source": "live",
            "status": "sent",
            "mutated": True,
            "message_id": data.get("id"),
            "decision_card_id": _strip_ctrl(decision_card_id),
        }

    next_id = max((int(m.get("id", 0)) for m in ledger["messages"]), default=0) + 1
    record = {
        "id": next_id,
        "type": kind,
        "stream": target if kind == "stream" else "",
        "to": target,
        "topic": clean_topic if kind == "stream" else "",
        "sender": _strip_ctrl(email) or "agent@whisperwell.local",
        "content": body,
        "decision_card_id": _strip_ctrl(decision_card_id),
        "created_at": now,
    }
    ledger["messages"].append(record)
    _write_ledger_0600(path, ledger)
    return {
        "ok": True,
        "source": "local_ledger",
        "status": "sent",
        "mutated": True,
        "message": record,
        "ledger_path": str(path),
    }


def whisperwell_broadcast(
    streams: list[str],
    topic: str,
    content: str,
    approved: bool = False,
    decision_card_id: str = "",
    server_url: str = "",
    email: str = "",
    api_key: str = "",
    ledger_path: str = "",
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Broadcast an announcement to multiple streams behind a Decision Card gate."""
    if not isinstance(streams, list) or not streams:
        return {"ok": False, "error": "streams must be a non-empty list"}
    clean_streams: list[str] = []
    for raw in streams[:20]:
        name, err = _clean_stream_name(str(raw))
        if err:
            return {"ok": False, "error": err}
        if name not in clean_streams:
            clean_streams.append(name)

    body = (content or "").strip()
    if not body or len(body) > MAX_CONTENT_LEN:
        return {"ok": False, "error": "content must be 1..10000 characters"}
    clean_topic = _strip_ctrl(topic)[:MAX_TOPIC_LEN] or "Announcement"

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not _strip_ctrl(decision_card_id):
        card_id = f"dc_ww_bcast_{secrets.token_hex(5)}"
        ledger["pending_cards"].append(
            {
                "card_id": card_id,
                "action": "whisperwell_broadcast",
                "streams": clean_streams,
                "topic": clean_topic,
                "content_preview": body[:200],
                "created_at": now,
            }
        )
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "streams": clean_streams,
            "mutated": False,
        }

    delivered: list[dict[str, Any]] = []
    for st in clean_streams:
        res = whisperwell_send_message(
            to=st,
            content=body,
            topic=clean_topic,
            msg_type="stream",
            approved=True,
            decision_card_id=decision_card_id,
            server_url=server_url,
            email=email,
            api_key=api_key,
            ledger_path=ledger_path,
            timeout_s=timeout_s,
        )
        if not res.get("ok"):
            return {
                "ok": False,
                "error": res.get("error", "Broadcast delivery failed"),
                "delivered": delivered,
            }
        delivered.append({"stream": st, "result": res})

    return {
        "ok": True,
        "status": "broadcast_sent",
        "mutated": True,
        "count": len(delivered),
        "streams": clean_streams,
        "delivered": delivered,
    }


def whisperwell_create_stream(
    name: str,
    description: str = "",
    invite_only: bool = False,
    approved: bool = False,
    decision_card_id: str = "",
    server_url: str = "",
    email: str = "",
    api_key: str = "",
    ledger_path: str = "",
    timeout_s: float = 8.0,
) -> dict[str, Any]:
    """Create/subscribe a stream behind a fail-closed Decision Card gate."""
    clean_name, err = _clean_stream_name(name)
    if err:
        return {"ok": False, "error": err}
    clean_desc = _strip_ctrl(description)[:240]

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not _strip_ctrl(decision_card_id):
        card_id = f"dc_ww_stream_{secrets.token_hex(5)}"
        ledger["pending_cards"].append(
            {
                "card_id": card_id,
                "action": "whisperwell_create_stream",
                "name": clean_name,
                "description": clean_desc,
                "invite_only": bool(invite_only),
                "created_at": now,
            }
        )
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "stream_name": clean_name,
            "mutated": False,
        }

    live_url = _strip_ctrl(server_url or os.environ.get("WHISPERWELL_URL") or "")
    if live_url:
        payload = [{"name": clean_name, "description": clean_desc}]
        ok, status, data, herr = _http_zulip_json(
            "POST",
            live_url,
            "/api/v1/users/me/subscriptions",
            form_data={
                "subscriptions": json.dumps(payload),
                "invite_only": "true" if invite_only else "false",
            },
            email=email,
            api_key=api_key,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "status": status, "error": herr}
        return {
            "ok": True,
            "source": "live",
            "status": "created",
            "mutated": True,
            "stream_name": clean_name,
            "response": data,
        }

    existing = next(
        (s for s in ledger["streams"] if str(s.get("name", "")).lower() == clean_name.lower()),
        None,
    )
    if existing is not None:
        return {
            "ok": True,
            "source": "local_ledger",
            "status": "exists",
            "mutated": False,
            "stream": existing,
        }
    next_sid = max((int(s.get("stream_id", 0)) for s in ledger["streams"]), default=0) + 1
    stream_obj = {
        "stream_id": next_sid,
        "name": clean_name,
        "description": clean_desc,
        "invite_only": bool(invite_only),
        "decision_card_id": _strip_ctrl(decision_card_id),
        "created_at": now,
    }
    ledger["streams"].append(stream_obj)
    _write_ledger_0600(path, ledger)
    return {
        "ok": True,
        "source": "local_ledger",
        "status": "created",
        "mutated": True,
        "stream": stream_obj,
        "ledger_path": str(path),
    }


def whisperwell_quadlet_render(
    hostname: str = "whisperwell.aitherium.com",
    listen_port: int = DEFAULT_WHISPERWELL_PORT,
    oidc_issuer: str = "https://zeroauthy.aitherium.com/",
    oidc_client_id: str = "whisperwell",
    network_name: str = "aither-network.network",
    image: str = DEFAULT_WHISPERWELL_IMAGE,
    env_file: str = "/etc/aither/aither-whisperwell.env",
    slice_name: str = "aither.slice",
    tunnel_origin_host: str = "10.89.2.1",
) -> dict[str, Any]:
    """Render secret-free Podman Quadlet + ZeroAuthy OIDC + tunnel snippet."""
    host = (
        _strip_ctrl(hostname)
        .removeprefix("https://")
        .removeprefix("http://")
        .rstrip("/")
    )
    if not host or not _HOST_RE.match(host):
        return {"ok": False, "error": f"Invalid hostname: {hostname!r}"}

    port = int(listen_port)
    if port < 1 or port > 65535:
        return {"ok": False, "error": f"listen_port must be 1..65535, got {port}"}

    issuer = _strip_ctrl(oidc_issuer)
    if not issuer.startswith("https://"):
        return {"ok": False, "error": f"oidc_issuer must use https://, got {oidc_issuer!r}"}
    if not issuer.endswith("/"):
        issuer = issuer + "/"

    cid = _strip_ctrl(oidc_client_id)
    if not cid:
        return {"ok": False, "error": "oidc_client_id must not be empty"}

    redirect_uri = f"https://{host}{WHISPERWELL_OIDC_CALLBACK_PATH}"
    oidc_settings = {
        "issuer": issuer,
        "discovery_url": f"{issuer}.well-known/openid-configuration",
        "client_id": cid,
        "client_secret": "<SET_FROM_SECRET_STORE>",
        "redirect_uri": redirect_uri,
        "scopes": ["openid", "profile", "email"],
        "use_pkce": True,
        "mobile_scheme": "whisperwell://",
    }

    container_unit = f"""# Generated by awpack/packs/whisperwell whisperwell_quadlet_render
# Place in /etc/containers/systemd/aither-whisperwell.container
[Unit]
Description=Whisperwell Zulip /api/v1/* Protocol Adapter over AitherRelay
After=network-online.target
Wants=network-online.target

[Container]
ContainerName=aither-whisperwell
Image={image}
Network={network_name}
NetworkAlias=aither-whisperwell
PublishPort=127.0.0.1:{port}:8215
PublishPort={tunnel_origin_host}:{port}:8215
Environment=ZULIP_ADAPTER_PORT=8215
Environment=WHISPERWELL_REALM_URI=https://{host}
Environment=WHISPERWELL_OIDC_ISSUER={issuer}
Environment=WHISPERWELL_OIDC_CLIENT_ID={cid}
EnvironmentFile={env_file}
PodmanArgs=--memory=512m

[Service]
Slice={slice_name}
Restart=always
TimeoutStartSec=60

[Install]
WantedBy=multi-user.target
"""

    env_example = f"""# Runtime secrets for aither-whisperwell ({env_file}, chmod 0600)
# Never commit real secrets to git.
WHISPERWELL_OIDC_CLIENT_SECRET=<SET_FROM_SECRET_STORE>
WHISPERWELL_PUSH_FCM_KEY=<SET_FROM_SECRET_STORE>
WHISPERWELL_PUSH_APNS_KEY=<SET_FROM_SECRET_STORE>
"""

    tunnel_yaml = f"""  # Paste into AitherOS/config/tunnel-routes.yaml under `routes:`:
  - hostname: "{host}"
    service: "http://{tunnel_origin_host}:{port}"
    description: "Whisperwell Zulip-compatible Team Chat over AitherRelay"
    health_check: /api/v1/server_settings
    critical: false
"""

    units = {
        "aither-whisperwell.container": container_unit,
        "aither-whisperwell.env.example": env_example,
        "zeroauthy-oidc.json": json.dumps(oidc_settings, indent=2) + "\n",
        "tunnel-routes.snippet.yaml": tunnel_yaml,
    }
    return {
        "ok": True,
        "hostname": host,
        "listen_port": port,
        "oidc_callback_url": redirect_uri,
        "oidc_settings": oidc_settings,
        "tunnel_route_yaml": tunnel_yaml,
        "files": sorted(units.keys()),
        "units": units,
    }
