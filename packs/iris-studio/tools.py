"""Public creator-facing tools for Iris x Eusyra Creator Studio (`awpack/packs/iris-studio`).

Exposes 7 tools:
  - iris_studio_engines
  - iris_studio_generate_art
  - iris_studio_generate_music
  - iris_studio_generate_music_video
  - iris_studio_job_status
  - iris_studio_list_jobs
  - iris_studio_mcp_config
"""

from __future__ import annotations

import json
import logging
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

DEFAULT_PUBLIC_STUDIO_URL = "https://iris.a30.run"
DEFAULT_PAIR_URL = "https://pair.aitherium.com"
USER_AGENT = "awpack-iris-studio/0.1.0"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,128}$")
_RAW_LICENSE_RE = re.compile(r"IRIS-CREATOR-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}")
logger = logging.getLogger(__name__)


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        return host in ("127.0.0.1", "localhost", "::1")
    except ValueError:
        return False


def _ssl_context_for(url: str) -> Optional[ssl.SSLContext]:
    if not url.lower().startswith("https://"):
        return None
    if _is_loopback_url(url):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def _mask_license_key(raw_key: str) -> str:
    raw = (raw_key or "").strip()
    parts = raw.split("-")
    if len(parts) >= 6 and parts[0] == "IRIS" and parts[1] == "CREATOR":
        return f"IRIS-CREATOR-{parts[2]}-****-****-{parts[-1]}"
    return "****"


def _scrub_secret_text(text: str) -> str:
    if not text:
        return ""
    return _RAW_LICENSE_RE.sub(lambda m: _mask_license_key(m.group(0)), text)


def _redact_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _redact_obj(v)
            for k, v in obj.items()
            if str(k).lower() not in ("license_key", "raw_key")
        }
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, str):
        return _scrub_secret_text(obj)
    return obj


def _read_creator_license() -> str:
    env_key = (os.environ.get("IRIS_CREATOR_LICENSE") or "").strip()
    if env_key:
        return env_key
    candidates: list[Path] = []
    file_env = (os.environ.get("IRIS_CREATOR_LICENSE_FILE") or "").strip()
    if file_env:
        candidates.append(Path(file_env).expanduser())
    candidates.extend(
        [
            Path.home() / ".aither" / "creator_license.txt",
            Path.home() / ".aither" / "creator_license.json",
        ]
    )
    for path in candidates:
        if not path.is_file():
            continue
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            continue
        if not raw:
            continue
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    val = str(obj.get("license_key") or obj.get("key") or "").strip()
                    if val:
                        return val
            except ValueError as exc:
                logger.debug("Skipping non-JSON creator license file %s: %s", path, exc)
        else:
            return raw.splitlines()[0].strip()
    return ""


def _resolve_studio_base(base_url: str = "") -> str:
    explicit = (base_url or "").strip().rstrip("/")
    if explicit:
        return explicit
    env_url = (os.environ.get("IRIS_STUDIO_URL") or "").strip().rstrip("/")
    if env_url:
        return env_url
    return DEFAULT_PUBLIC_STUDIO_URL


def _auth_headers() -> dict[str, str]:
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    lic = _read_creator_license()
    if lic:
        headers["X-Creator-License"] = lic
    return headers


def _http_json(
    method: str,
    url: str,
    payload: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 30.0,
) -> tuple[int, Any]:
    hdrs = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    body_bytes: Optional[bytes] = None
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        body_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
    ctx = _ssl_context_for(url)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw) if raw else {}
            except ValueError:
                return resp.status, {"raw": _scrub_secret_text(raw[:400])}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"error": _scrub_secret_text(raw[:400])}
        return exc.code, parsed
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def iris_studio_engines(base_url: str = "") -> dict[str, Any]:
    """Check live Iris x Eusyra Creator Studio Art, Music, and Music Video engine readiness."""
    base = _resolve_studio_base(base_url)
    st, data = _http_json("GET", f"{base}/api/studio/engines", timeout=10.0)
    if st != 200 or not isinstance(data, dict):
        return {"ok": False, "status": st, "base_url": base, "error": _redact_obj(data)}
    return {"ok": bool(data.get("ok", True)), "status": st, "base_url": base, **data}


def iris_studio_generate_art(
    prompt: str,
    style: str = "cinematic",
    aspect_ratio: str = "1:1",
    steps: int = 2,
    cfg: float = 4.5,
    seed: Optional[int] = None,
    count: int = 1,
    wait: bool = False,
    base_url: str = "",
) -> dict[str, Any]:
    """Submit an Art generation job to Iris x Eusyra Studio (SANA-Sprint 0.6B TRT)."""
    clean_prompt = (prompt or "").strip()
    if len(clean_prompt) < 2:
        return {"ok": False, "error": "prompt must be at least 2 characters"}
    base = _resolve_studio_base(base_url)
    payload: dict[str, Any] = {
        "prompt": clean_prompt,
        "style": style,
        "aspect_ratio": aspect_ratio,
        "steps": int(steps),
        "cfg": float(cfg),
        "count": int(count),
        "wait": bool(wait),
    }
    if seed is not None:
        payload["seed"] = int(seed)
    st, data = _http_json(
        "POST",
        f"{base}/api/studio/art/generate",
        payload=payload,
        headers=_auth_headers(),
        timeout=180.0 if wait else 30.0,
    )
    return {
        "ok": st in (200, 201, 202),
        "status": st,
        "base_url": base,
        "result": _redact_obj(data),
    }


def iris_studio_generate_music(
    caption: str,
    lyrics: str = "",
    duration: float = 24.0,
    bpm: Optional[int] = None,
    keyscale: Optional[str] = None,
    seed: Optional[int] = None,
    format: str = "mp3",
    base_url: str = "",
) -> dict[str, Any]:
    """Submit a Music generation job to Iris x Eusyra Studio (ACE Music V1 Flash)."""
    clean_caption = (caption or "").strip()
    if len(clean_caption) < 2:
        return {"ok": False, "error": "caption must be at least 2 characters"}
    base = _resolve_studio_base(base_url)
    payload: dict[str, Any] = {
        "caption": clean_caption,
        "lyrics": lyrics or "",
        "duration": float(duration),
        "format": format,
    }
    if bpm is not None:
        payload["bpm"] = int(bpm)
    if keyscale:
        payload["keyscale"] = str(keyscale)
    if seed is not None:
        payload["seed"] = int(seed)
    st, data = _http_json(
        "POST",
        f"{base}/api/studio/music/generate",
        payload=payload,
        headers=_auth_headers(),
        timeout=30.0,
    )
    return {
        "ok": st in (200, 201, 202),
        "status": st,
        "base_url": base,
        "result": _redact_obj(data),
    }


def iris_studio_generate_music_video(
    music_prompt: str,
    visual_prompt: str,
    title: str = "",
    lyrics: str = "",
    duration: float = 20.0,
    bpm: Optional[int] = None,
    aspect_ratio: str = "16:9",
    scene_count: int = 3,
    style: str = "cinematic",
    seed: Optional[int] = None,
    base_url: str = "",
) -> dict[str, Any]:
    """Submit an end-to-end Music Video render job (ACE Music + SANA-Sprint + FFmpeg H.264/AAC)."""
    mp = (music_prompt or "").strip()
    vp = (visual_prompt or "").strip()
    if len(mp) < 2 or len(vp) < 2:
        return {
            "ok": False,
            "error": "music_prompt and visual_prompt must each be at least 2 characters",
        }
    base = _resolve_studio_base(base_url)
    payload: dict[str, Any] = {
        "title": (title or "").strip(),
        "music_prompt": mp,
        "visual_prompt": vp,
        "lyrics": lyrics or "",
        "duration": float(duration),
        "aspect_ratio": aspect_ratio,
        "scene_count": int(scene_count),
        "style": style,
    }
    if bpm is not None:
        payload["bpm"] = int(bpm)
    if seed is not None:
        payload["seed"] = int(seed)
    st, data = _http_json(
        "POST",
        f"{base}/api/studio/music-video/generate",
        payload=payload,
        headers=_auth_headers(),
        timeout=30.0,
    )
    return {
        "ok": st in (200, 201, 202),
        "status": st,
        "base_url": base,
        "result": _redact_obj(data),
    }


def iris_studio_job_status(job_id: str, base_url: str = "") -> dict[str, Any]:
    """Poll status, stage progress, and signed artifact URLs for a Studio job."""
    jid = (job_id or "").strip()
    if not _SAFE_ID_RE.match(jid):
        return {"ok": False, "error": "invalid job_id format"}
    base = _resolve_studio_base(base_url)
    st, data = _http_json(
        "GET",
        f"{base}/api/studio/jobs/{urllib.parse.quote(jid, safe='')}",
        headers=_auth_headers(),
        timeout=15.0,
    )
    return {
        "ok": st == 200,
        "status": st,
        "base_url": base,
        "job": _redact_obj(data),
    }


def iris_studio_list_jobs(limit: int = 20, base_url: str = "") -> dict[str, Any]:
    """List recent Iris x Eusyra Studio renders for the active Creator License."""
    base = _resolve_studio_base(base_url)
    safe_limit = max(1, min(int(limit), 100))
    st, data = _http_json(
        "GET",
        f"{base}/api/studio/jobs?limit={safe_limit}",
        headers=_auth_headers(),
        timeout=15.0,
    )
    return {
        "ok": st == 200,
        "status": st,
        "base_url": base,
        "data": _redact_obj(data),
    }


def iris_studio_mcp_config(
    client: str = "claude_code",
    include_pair: bool = True,
    studio_url: str = DEFAULT_PUBLIC_STUDIO_URL,
    pair_url: str = DEFAULT_PAIR_URL,
) -> dict[str, Any]:
    """Return copy-paste .mcp.json and CLI snippets for iris.a30.run/mcp and pair.aitherium.com."""
    s_url = (studio_url or DEFAULT_PUBLIC_STUDIO_URL).strip().rstrip("/")
    p_url = (pair_url or DEFAULT_PAIR_URL).strip().rstrip("/")
    mcp_servers: dict[str, Any] = {
        "iris-studio": {
            "type": "http",
            "url": f"{s_url}/mcp",
            "headers": {
                "X-Creator-License": "${IRIS_CREATOR_LICENSE}",
            },
        }
    }
    if include_pair:
        mcp_servers["aither-studio-pair"] = {
            "type": "http",
            "url": f"{p_url}/mcp",
        }
    mcp_json = {"mcpServers": mcp_servers}
    return {
        "ok": True,
        "client": (client or "claude_code").strip().lower(),
        "mcp_endpoint": f"{s_url}/mcp",
        "pair_portal": p_url,
        "webmcp_scripts": [
            f"{s_url}/webmcp.js",
            "https://iris.aitherium.com/webmcp.js",
        ],
        "mcp_json": mcp_json,
        "mcp_json_text": json.dumps(mcp_json, indent=2),
        "cli_snippets": {
            "claude_code": f"claude mcp add --transport http iris-studio {s_url}/mcp",
            "adk_pack": "adk pack enable iris-studio",
            "env_hint": "export IRIS_CREATOR_LICENSE='<your-license-key>'",
        },
    }
