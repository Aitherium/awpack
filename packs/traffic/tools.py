"""AitherOS Traffic Meter & Playground Mode awpack tools (agent parity)."""
from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _genesis_base() -> str:
    return (os.environ.get("AITHER_GENESIS_URL") or "https://127.0.0.1:8001").strip().rstrip("/")


def _ssl_ctx(url: str = "") -> ssl.SSLContext:
    for env_var in ("AITHER_CA_BUNDLE", "SSL_CERT_FILE"):
        ca_path = (os.environ.get(env_var) or "").strip()
        if ca_path and os.path.isfile(ca_path):
            return ssl.create_default_context(cafile=ca_path)
    ctx = ssl.create_default_context()
    host = ""
    if url:
        try:
            host = (urllib.parse.urlparse(url).hostname or "").strip().lower().rstrip(".")
        except ValueError:
            host = ""
    allow_insecure = (os.environ.get("AITHER_ALLOW_INSECURE_LOOPBACK") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if allow_insecure and host in _LOOPBACK_HOSTS:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _internal_headers() -> Dict[str, str]:
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    sec = os.environ.get("AITHER_INTERNAL_SECRET", "").strip()
    if sec:
        headers["X-Internal-Key"] = sec
        headers["X-Internal-Token"] = sec
    return headers


def _call(method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    url = f"{_genesis_base()}{path}"
    ctx = _ssl_ctx(url) if url.lower().startswith("https://") else None
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=_internal_headers(), method=method)
    try:
        with urllib.request.urlopen(req, timeout=8.0, context=ctx) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return {"ok": False, "status": exc.code, "error": err[:300]}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def traffic_meter_status(refresh: bool = True) -> Dict[str, Any]:
    """Fetch live host, LLM/GPU, RPS, queue depth, and Playground Mode status."""
    q = "?refresh=true" if refresh else ""
    return _call("GET", f"/api/v1/traffic/meter{q}")


def traffic_mode_set(
    mode: str = "auto_surge",
    max_external_seats: Optional[int] = None,
    auto_surge_threshold: Optional[float] = None,
    chat_room: Optional[str] = None,
    announcement: Optional[str] = None,
) -> Dict[str, Any]:
    """Update platform traffic mode (normal | auto_surge | playground) and queue parameters."""
    payload: Dict[str, Any] = {"mode": mode}
    if max_external_seats is not None:
        payload["max_external_seats_override"] = max_external_seats
    if auto_surge_threshold is not None:
        payload["auto_surge_threshold"] = auto_surge_threshold
    if chat_room is not None:
        payload["chat_room"] = chat_room
    if announcement is not None:
        payload["announcement"] = announcement
    return _call("POST", "/api/v1/traffic/mode", payload)


def traffic_playground_toggle(
    enabled: bool,
    max_external_seats: Optional[int] = None,
    announcement: Optional[str] = None,
) -> Dict[str, Any]:
    """Immediately flip Playground Queue Mode ON or OFF."""
    if enabled:
        payload: Dict[str, Any] = {}
        if max_external_seats is not None:
            payload["max_external_seats"] = max_external_seats
        if announcement is not None:
            payload["announcement"] = announcement
        return _call("POST", "/api/v1/traffic/playground/on", payload)
    return _call("POST", "/api/v1/traffic/playground/off", {})
