"""Persona tool pack implementation — stdlib-only HTTP loopback bridge for Desk / Persona.

Connects to the local AitherOS Desk / Persona bridge (default ``http://127.0.0.1:47931``,
overridable via ``AITHER_PERSONA_URL``, ``AWDESK_URL``, or ``DESK_BRIDGE_PORT``) using
Python's standard library so the pack has zero external dependencies and never crashes
when the desktop avatar bridge is offline.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("awpack.persona")

DEFAULT_BRIDGE_PORT = 47931
DEFAULT_BASE_URL = f"http://127.0.0.1:{DEFAULT_BRIDGE_PORT}"
DEFAULT_TIMEOUT_S = 2.0
MOBILE_DEEP_LINK = "aither://persona"
DESKTOP_EXTENSION = "persona"

BUILTIN_ANIMATIONS: Tuple[str, ...] = (
    "IDLE",
    "GREETING",
    "TALK",
    "HAPPY",
    "FINGER_GUN",
    "DANCE",
)

EMOTION_ANIMATIONS: Dict[str, str] = {
    "neutral": "IDLE",
    "idle": "IDLE",
    "hello": "GREETING",
    "greet": "GREETING",
    "greeting": "GREETING",
    "talk": "TALK",
    "happy": "HAPPY",
    "joy": "HAPPY",
    "playful": "FINGER_GUN",
    "finger_gun": "FINGER_GUN",
    "finger-gun": "FINGER_GUN",
    "excited": "DANCE",
    "celebrate": "DANCE",
    "dance": "DANCE",
}

FILE_ANIMATION_RE = re.compile(r"^FILE:[\w.-]+\.vrma$")
CHARACTER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VALID_ACTIVITIES: Tuple[str, ...] = ("idle", "listening", "speaking")
VALID_PHASES: Tuple[str, ...] = ("inactive", "starting", "active", "stopping")


def _base_url() -> str:
    """Resolve the Persona / awdesk loopback bridge base URL."""
    for env_key in ("AITHER_PERSONA_URL", "AWDESK_URL"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            return raw.rstrip("/")
    port_raw = os.environ.get("DESK_BRIDGE_PORT", "").strip()
    if port_raw.isdigit():
        port = int(port_raw)
        if 1 <= port <= 65535:
            return f"http://127.0.0.1:{port}"
    return DEFAULT_BASE_URL


def _timeout_s() -> float:
    """Resolve bounded HTTP timeout in seconds."""
    raw = os.environ.get("AITHER_PERSONA_TIMEOUT", "").strip()
    if raw:
        try:
            val = float(raw)
            if math.isfinite(val):
                return max(0.2, min(val, 10.0))
        except ValueError as exc:
            logger.debug("ignoring invalid AITHER_PERSONA_TIMEOUT %r: %s", raw, exc)
    return DEFAULT_TIMEOUT_S


def _persona_enabled() -> bool:
    """Return False only when explicitly disabled via ADK_PERSONA=0/false/no/off."""
    return os.environ.get("ADK_PERSONA", "1").strip().lower() not in (
        "0",
        "false",
        "no",
        "off",
    )


def _meta(endpoint: str) -> Dict[str, str]:
    return {
        "endpoint": endpoint,
        "mobile_deep_link": MOBILE_DEEP_LINK,
        "desktop_extension": DESKTOP_EXTENSION,
    }


def _parse_json_or_sse(raw: str) -> Any:
    """Parse plain JSON or Server-Sent Events ``data: {...}`` frames."""
    text = raw.strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except ValueError as exc:
        logger.debug("response is not plain JSON, checking SSE frames: %s", exc)
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if stripped.startswith("data:"):
            candidate = stripped[5:].strip()
            if not candidate or candidate == "[DONE]":
                continue
            try:
                return json.loads(candidate)
            except ValueError:
                continue
    return {"detail": text[:300]}


def _http_request(
    method: str,
    url: str,
    *,
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
) -> Tuple[int, Any, Optional[str]]:
    """Perform a bounded HTTP request and never raise on offline/network failure."""
    req_headers: Dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "awpack-persona/0.1",
    }
    if headers:
        req_headers.update(headers)
    data: Optional[bytes] = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout or _timeout_s()) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), _parse_json_or_sse(raw), None
    except urllib.error.HTTPError as exc:
        try:
            err_raw = exc.read().decode("utf-8", errors="replace")
        except OSError:
            err_raw = str(exc)
        parsed = _parse_json_or_sse(err_raw)
        detail = (
            parsed.get("error") or parsed.get("detail")
            if isinstance(parsed, dict)
            else err_raw
        )
        return int(exc.code), parsed, str(detail or f"HTTP {exc.code}")
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        logger.debug("persona bridge %s %s failed: %s", method, url, exc)
        return 0, None, f"{type(exc).__name__}: {exc}"


def _fetch_voice_state(endpoint: str) -> Dict[str, Any]:
    """Read current voice state from GET /health so partial updates pass bridge validation."""
    default_state: Dict[str, Any] = {
        "phase": "active",
        "activity": "idle",
        "microphoneMuted": False,
        "outputMuted": False,
    }
    status, body, _ = _http_request("GET", f"{endpoint}/health")
    if status != 200 or not isinstance(body, dict):
        return default_state
    last_state = body.get("lastState")
    if not isinstance(last_state, dict):
        return default_state
    phase = last_state.get("phase")
    activity = last_state.get("activity")
    return {
        "phase": phase if phase in VALID_PHASES else "active",
        "activity": activity if activity in VALID_ACTIVITIES else "idle",
        "microphoneMuted": bool(last_state.get("microphoneMuted", False)),
        "outputMuted": bool(last_state.get("outputMuted", False)),
    }


def _normalize_animation(animation: str) -> Optional[str]:
    raw = str(animation or "IDLE").strip()
    if not raw:
        return "IDLE"
    if FILE_ANIMATION_RE.match(raw):
        return raw
    upper = raw.upper()
    if upper in BUILTIN_ANIMATIONS:
        return upper
    return EMOTION_ANIMATIONS.get(raw.lower())


def persona_status() -> Dict[str, Any]:
    """Check whether the local Persona / Desk bridge (:47931) is live and return its status."""
    endpoint = _base_url()
    meta = _meta(endpoint)
    if not _persona_enabled():
        return {"ok": False, "available": False, "status": 0, "reason": "ADK_PERSONA=0", **meta}
    status, body, err = _http_request("GET", f"{endpoint}/health")
    if status == 200 and isinstance(body, dict):
        return {
            "ok": bool(body.get("ok", True)),
            "available": True,
            "status": status,
            "lastState": body.get("lastState"),
            "avatar": body.get("avatar"),
            "stage": body.get("stage"),
            "panelMode": body.get("panelMode"),
            **meta,
        }
    return {
        "ok": False,
        "available": False,
        "status": status,
        "error": err or f"unexpected bridge status {status}",
        **meta,
    }


def persona_animate(animation: str = "IDLE") -> Dict[str, Any]:
    """Trigger an avatar animation (IDLE, GREETING, TALK, HAPPY, FINGER_GUN, DANCE, FILE:*.vrma)."""
    endpoint = _base_url()
    meta = _meta(endpoint)
    if not _persona_enabled():
        return {
            "ok": False,
            "sent": False,
            "status": 0,
            "animation": str(animation or "IDLE").strip(),
            "reason": "ADK_PERSONA=0",
            **meta,
        }
    normalized = _normalize_animation(animation)
    if normalized is None:
        return {
            "ok": False,
            "sent": False,
            "status": 422,
            "animation": str(animation or "").strip(),
            "valid_animations": list(BUILTIN_ANIMATIONS),
            "error": (
                "animation must be one of IDLE, GREETING, TALK, HAPPY, FINGER_GUN, DANCE, "
                "a known emotion alias, or FILE:<name>.vrma"
            ),
            **meta,
        }
    status, _, err = _http_request(
        "POST",
        f"{endpoint}/events",
        payload={"type": "animation", "animation": normalized},
    )
    sent = status in (200, 202, 204)
    res: Dict[str, Any] = {
        "ok": sent,
        "sent": sent,
        "status": status,
        "animation": normalized,
        **meta,
    }
    if not sent and err:
        res["error"] = err
    return res


def persona_set_character(name: str) -> Dict[str, Any]:
    """Switch the active Desk / Persona avatar to a named character from the installed roster."""
    endpoint = _base_url()
    meta = _meta(endpoint)
    char_name = str(name or "").strip()
    if not _persona_enabled():
        return {
            "ok": False,
            "sent": False,
            "switched": False,
            "status": 0,
            "character": char_name,
            "reason": "ADK_PERSONA=0",
            **meta,
        }
    if not CHARACTER_NAME_RE.match(char_name) or ".." in char_name:
        return {
            "ok": False,
            "sent": False,
            "switched": False,
            "status": 422,
            "character": char_name,
            "error": "character name must be 1-64 characters matching [A-Za-z0-9._-] without '..'",
            **meta,
        }

    # Primary path for awdesk (:47931): MCP JSON-RPC tools/call -> set_character
    mcp_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "set_character", "arguments": {"name": char_name}},
    }
    status, body, err = _http_request(
        "POST",
        f"{endpoint}/mcp",
        payload=mcp_payload,
        headers={"Accept": "application/json, text/event-stream"},
    )
    if status == 200 and isinstance(body, dict):
        if "error" in body and body["error"]:
            rpc_err = body["error"]
            msg = rpc_err.get("message") if isinstance(rpc_err, dict) else str(rpc_err)
            return {
                "ok": False,
                "sent": True,
                "switched": False,
                "status": status,
                "character": char_name,
                "transport": "mcp",
                "error": str(msg),
                **meta,
            }
        result = body.get("result") if isinstance(body.get("result"), dict) else {}
        content = result.get("content") if isinstance(result.get("content"), list) else []
        texts = [
            str(item.get("text") or "")
            for item in content
            if isinstance(item, dict) and item.get("text")
        ]
        detail = " ".join(texts).strip()
        refused = bool(result.get("isError")) or "was not shown" in detail.lower()
        return {
            "ok": not refused,
            "sent": True,
            "switched": not refused,
            "status": status,
            "character": char_name,
            "transport": "mcp",
            "detail": detail,
            **meta,
        }

    # Compatibility fallback for standalone Persona bridges without /mcp
    if status in (404, 405):
        ev_status, _, ev_err = _http_request(
            "POST",
            f"{endpoint}/events",
            payload={"type": "character", "character": char_name},
        )
        sent = ev_status in (200, 202, 204)
        out: Dict[str, Any] = {
            "ok": sent,
            "sent": sent,
            "switched": sent,
            "status": ev_status,
            "character": char_name,
            "transport": "events",
            **meta,
        }
        if not sent and ev_err:
            out["error"] = ev_err
        return out

    return {
        "ok": False,
        "sent": False,
        "switched": False,
        "status": status,
        "character": char_name,
        "transport": "mcp",
        "error": err or f"HTTP {status}",
        **meta,
    }


def persona_speak_state(activity: str = "idle", phase: str = "") -> Dict[str, Any]:
    """Set avatar voice activity (idle, listening, or speaking) while preserving mute flags."""
    endpoint = _base_url()
    meta = _meta(endpoint)
    act = str(activity or "idle").strip().lower()
    ph = str(phase or "").strip().lower()
    if not _persona_enabled():
        return {
            "ok": False,
            "sent": False,
            "status": 0,
            "activity": act,
            "reason": "ADK_PERSONA=0",
            **meta,
        }
    if act not in VALID_ACTIVITIES:
        return {
            "ok": False,
            "sent": False,
            "status": 422,
            "activity": act,
            "error": "activity must be one of: idle, listening, speaking",
            **meta,
        }
    if ph and ph not in VALID_PHASES:
        return {
            "ok": False,
            "sent": False,
            "status": 422,
            "activity": act,
            "phase": ph,
            "error": "phase must be one of: inactive, starting, active, stopping",
            **meta,
        }
    next_state = _fetch_voice_state(endpoint)
    next_state["activity"] = act
    if ph:
        next_state["phase"] = ph
    elif act != "idle" and next_state.get("phase") == "inactive":
        next_state["phase"] = "active"
    status, _, err = _http_request(
        "POST",
        f"{endpoint}/events",
        payload={"type": "state", "state": next_state},
    )
    sent = status in (200, 202, 204)
    res: Dict[str, Any] = {
        "ok": sent,
        "sent": sent,
        "status": status,
        "activity": act,
        "state": next_state,
        **meta,
    }
    if not sent and err:
        res["error"] = err
    return res


def persona_audio_level(level: float) -> Dict[str, Any]:
    """Update the avatar's normalized audio input/output RMS level (0.0 to 1.0)."""
    endpoint = _base_url()
    meta = _meta(endpoint)
    if not _persona_enabled():
        return {
            "ok": False,
            "sent": False,
            "status": 0,
            "level": level,
            "reason": "ADK_PERSONA=0",
            **meta,
        }
    try:
        numeric = float(level)
    except (TypeError, ValueError):
        return {
            "ok": False,
            "sent": False,
            "status": 422,
            "level": level,
            "error": "level must be a finite number between 0.0 and 1.0",
            **meta,
        }
    if not math.isfinite(numeric):
        return {
            "ok": False,
            "sent": False,
            "status": 422,
            "level": level,
            "error": "level must be a finite number between 0.0 and 1.0",
            **meta,
        }
    clamped = max(0.0, min(1.0, numeric))
    status, _, err = _http_request(
        "POST",
        f"{endpoint}/events",
        payload={"type": "audio-level", "level": clamped},
    )
    sent = status in (200, 202, 204)
    res: Dict[str, Any] = {
        "ok": sent,
        "sent": sent,
        "status": status,
        "level": clamped,
        **meta,
    }
    if not sent and err:
        res["error"] = err
    return res


def persona_mute_microphone(muted: bool = True) -> Dict[str, Any]:
    """Mute or unmute the avatar's microphone indicator while preserving other voice state."""
    endpoint = _base_url()
    meta = _meta(endpoint)
    flag = bool(muted)
    if not _persona_enabled():
        return {
            "ok": False,
            "sent": False,
            "status": 0,
            "muted": flag,
            "reason": "ADK_PERSONA=0",
            **meta,
        }
    next_state = _fetch_voice_state(endpoint)
    next_state["microphoneMuted"] = flag
    status, _, err = _http_request(
        "POST",
        f"{endpoint}/events",
        payload={"type": "state", "state": next_state},
    )
    sent = status in (200, 202, 204)
    res: Dict[str, Any] = {
        "ok": sent,
        "sent": sent,
        "status": status,
        "muted": flag,
        "state": next_state,
        **meta,
    }
    if not sent and err:
        res["error"] = err
    return res


def persona_mute_output(muted: bool = True) -> Dict[str, Any]:
    """Mute or unmute the avatar's voice output indicator while preserving other voice state."""
    endpoint = _base_url()
    meta = _meta(endpoint)
    flag = bool(muted)
    if not _persona_enabled():
        return {
            "ok": False,
            "sent": False,
            "status": 0,
            "muted": flag,
            "reason": "ADK_PERSONA=0",
            **meta,
        }
    next_state = _fetch_voice_state(endpoint)
    next_state["outputMuted"] = flag
    status, _, err = _http_request(
        "POST",
        f"{endpoint}/events",
        payload={"type": "state", "state": next_state},
    )
    sent = status in (200, 202, 204)
    res: Dict[str, Any] = {
        "ok": sent,
        "sent": sent,
        "status": status,
        "muted": flag,
        "state": next_state,
        **meta,
    }
    if not sent and err:
        res["error"] = err
    return res
