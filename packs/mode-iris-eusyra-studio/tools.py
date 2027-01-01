"""Creative Studio mode tools (`mode-iris-eusyra-studio`)."""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_STUDIO_URL = "https://eusyra.com"
DEFAULT_MICROSCHEDULER_URL = "https://127.0.0.1:8150"
DEFAULT_MEDIA_PLANE_URL = "http://127.0.0.1:8098"
DEFAULT_EUSYRA_SOUND_URL = "http://127.0.0.1:4195"
DEFAULT_IRIS_LOCAL_URL = "https://127.0.0.1:8786"

COMPOSED_PACKS = (
    "iris-studio",
    "persona",
    "aither-brain-mcp",
    "secure-mcp",
)

CAMERA_CUES = (
    "wide establishing crane shot, atmospheric depth",
    "slow orbital push-in, rim-lit silhouette",
    "macro texture detail, shallow depth of field",
    "dynamic tracking sweep synced to drop",
    "low-angle heroic vista in volumetric mist",
    "grand pull-back finale fade",
)

_CAMELOT_RE = re.compile(r"^(1[0-2]|[1-9])([AB])$")

_CAMELOT_KEYS: dict[str, str] = {
    "1A": "Ab Minor",
    "1B": "B Major",
    "2A": "Eb Minor",
    "2B": "Gb Major",
    "3A": "Bb Minor",
    "3B": "Db Major",
    "4A": "F Minor",
    "4B": "Ab Major",
    "5A": "C Minor",
    "5B": "Eb Major",
    "6A": "G Minor",
    "6B": "Bb Major",
    "7A": "D Minor",
    "7B": "F Major",
    "8A": "A Minor",
    "8B": "C Major",
    "9A": "E Minor",
    "9B": "G Major",
    "10A": "B Minor",
    "10B": "D Major",
    "11A": "F# Minor",
    "11B": "A Major",
    "12A": "Db Minor",
    "12B": "E Major",
}


def _resolve_ca_bundle() -> str | None:
    """Return the first existing internal CA bundle path, or None to use system trust."""
    candidates: list[str] = []
    for env_key in ("AITHER_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            candidates.append(val)
    lib_dir = (os.environ.get("AITHER_LIBRARY") or "").strip()
    if lib_dir:
        candidates.extend(
            [
                os.path.join(lib_dir, "Data", "tls", "combined-ca-bundle.pem"),
                os.path.join(lib_dir, "Data", "tls", "ca-chain.pem"),
            ]
        )
    candidates.extend(
        [
            "/app/AitherOS/Library/Data/tls/combined-ca-bundle.pem",
            "/app/AitherOS/Library/Data/tls/ca-chain.pem",
            "/var/mnt/e/AitherOS-Data/Library/Data/tls/combined-ca-bundle.pem",
            "/var/mnt/c/AitherOS-Data/Library/Data/tls/combined-ca-bundle.pem",
            "/mnt/c/AitherOS-Data/Library/Data/tls/ca-chain.pem",
        ]
    )
    for cand in candidates:
        if cand and Path(cand).is_file():
            return cand
    return None


def _ssl_context(url: str) -> ssl.SSLContext | None:
    """Build a verifying TLS context trusting the internal CA when present."""
    if not url.lower().startswith("https://"):
        return None
    ca_file = _resolve_ca_bundle()
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def _fleet_lanes() -> dict[str, Any]:
    """Return verified AitherOS creative fleet routing endpoints (no retired models)."""
    ms_url = (
        os.environ.get("AITHER_MICROSCHEDULER_URL")
        or DEFAULT_MICROSCHEDULER_URL
    ).rstrip("/")
    if ms_url.startswith("http://"):
        ms_url = "https://" + ms_url[len("http://") :]
    ms_url = ms_url.replace("//localhost:", "//127.0.0.1:")

    media_url = (os.environ.get("AWZEAL_PLANE1_URL") or DEFAULT_MEDIA_PLANE_URL).rstrip("/")
    sound_url = (os.environ.get("AITHER_EUSYRA_SOUND_URL") or DEFAULT_EUSYRA_SOUND_URL).rstrip("/")
    iris_url = (
        os.environ.get("AITHER_IRIS_URL")
        or os.environ.get("AITHER_MEDIAFORGE_URL")
        or DEFAULT_IRIS_LOCAL_URL
    ).rstrip("/")
    if iris_url.startswith("http://"):
        iris_url = "https://" + iris_url[len("http://") :]
    iris_url = iris_url.replace("//localhost:", "//127.0.0.1:")

    return {
        "microscheduler_url": ms_url,
        "media_plane_url": media_url,
        "media_plane_services": ["kimodo", "chatterbox"],
        "eusyra_sound_url": sound_url,
        "iris_local_url": iris_url,
        "ca_bundle_present": _resolve_ca_bundle() is not None,
    }


def _probe_engines(base_url: str) -> dict[str, Any]:
    url = f"{base_url.rstrip('/')}/api/studio/engines"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return {"ok": False, "status": 0, "error": f"Invalid studio URL scheme: {parsed.scheme!r}"}
    ctx = _ssl_context(url)
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "awpack-mode-iris-studio/0.1.0"},
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=5.0) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
            return {"ok": resp.status == 200, "status": resp.status, "body": body}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {"ok": False, "status": 0, "error": f"{type(exc).__name__}: {exc}"}


def studio_mode_status(base_url: str = "", packs_root: str = "") -> dict[str, Any]:
    """Audit composed Studio packs and live Iris x Eusyra Art/Music/MV engine availability."""
    search_dirs = [Path(__file__).resolve().parent.parent, Path.home() / ".aither" / "packs"]
    if (packs_root or "").strip():
        search_dirs.insert(0, Path(packs_root).expanduser())
    pack_states = {
        pid: any((d / pid).is_dir() for d in search_dirs if d.is_dir()) for pid in COMPOSED_PACKS
    }
    missing = [pid for pid, ok in pack_states.items() if not ok]
    target = (base_url or os.environ.get("IRIS_STUDIO_URL") or DEFAULT_STUDIO_URL).rstrip("/")
    probe = _probe_engines(target)
    byok_ready = any(
        bool((os.environ.get(k) or "").strip())
        for k in ("GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY")
    )
    return {
        "ok": len(missing) == 0,
        "mode": "iris-eusyra-studio",
        "missing_packs": missing,
        "packs": pack_states,
        "studio_url": target,
        "engines_reachable": probe["ok"],
        "fleet_lanes": _fleet_lanes(),
        "byok_key_present": byok_ready,
        "creator_license_present": bool((os.environ.get("IRIS_CREATOR_LICENSE") or "").strip()),
        "enable_command": "adk pack enable mode-iris-eusyra-studio",
        "awsh_command": "awsh mode use iris-eusyra-studio",
    }


def studio_storyboard_plan(
    title: str,
    music_prompt: str,
    visual_theme: str,
    duration_s: float = 30.0,
    bpm: int = 120,
    scene_count: int = 4,
    aspect_ratio: str = "16:9",
) -> dict[str, Any]:
    """Build a beat-synced Music Video / DarkMatter storyboard and ready-to-submit API payload."""
    clean_title = (title or "Untitled Session").strip()[:120]
    mp = (music_prompt or "").strip()
    vt = (visual_theme or "").strip()
    if len(mp) < 2 or len(vt) < 2:
        return {"ok": False, "error": "music_prompt and visual_theme must be >= 2 characters"}

    try:
        dur = max(10.0, min(float(duration_s), 120.0))
        safe_bpm = max(40, min(int(bpm), 240))
        scenes_n = max(2, min(int(scene_count), 6))
    except (TypeError, ValueError) as exc:
        return {"ok": False, "error": f"Invalid numeric storyboard parameter: {exc}"}

    beats_per_sec = safe_bpm / 60.0
    sec_per_scene = dur / scenes_n
    norm_aspect = aspect_ratio if aspect_ratio in ("16:9", "9:16", "1:1") else "16:9"

    scenes: list[dict[str, Any]] = []
    for idx in range(scenes_n):
        t0 = round(idx * sec_per_scene, 2)
        t1 = round((idx + 1) * sec_per_scene, 2)
        cam = CAMERA_CUES[idx % len(CAMERA_CUES)]
        scenes.append(
            {
                "scene": idx + 1,
                "start_s": t0,
                "end_s": t1,
                "start_beat": round(t0 * beats_per_sec),
                "camera_cue": cam,
                "prompt": f"{vt}, {cam}",
            }
        )

    return {
        "ok": True,
        "mode": "iris-eusyra-studio",
        "title": clean_title,
        "bpm": safe_bpm,
        "duration_s": dur,
        "aspect_ratio": norm_aspect,
        "scenes": scenes,
        "iris_studio_generate_music_video_payload": {
            "title": clean_title,
            "music_prompt": mp,
            "visual_prompt": vt,
            "duration": dur,
            "bpm": safe_bpm,
            "aspect_ratio": norm_aspect,
            "scene_count": scenes_n,
        },
    }


def studio_dj_choreo_cue(
    bpm: int = 124,
    camelot_key: str = "8A",
    energy: str = "peak",
    avatar_vrm: str = "aither-v2",
) -> dict[str, Any]:
    """Compute Camelot Wheel harmonic transitions and beat-synced VRM/VRMA choreography cues."""
    key_norm = (camelot_key or "8A").strip().upper()
    m = _CAMELOT_RE.match(key_norm)
    if not m:
        return {"ok": False, "error": "camelot_key must match 1A..12A or 1B..12B (e.g. 8A)"}
    try:
        safe_bpm = max(60, min(int(bpm), 200))
    except (TypeError, ValueError) as exc:
        return {"ok": False, "error": f"Invalid bpm: {exc}"}

    num = int(m.group(1))
    letter = m.group(2)
    prev_num = 12 if num == 1 else num - 1
    next_num = 1 if num == 12 else num + 1
    rel_letter = "B" if letter == "A" else "A"

    bar_s = round((60.0 / safe_bpm) * 4.0, 3)
    phrase_s = round(bar_s * 8.0, 3)
    lvl = (energy or "peak").strip().lower()
    if lvl not in ("peak", "warmup", "breakdown"):
        lvl = "breakdown"
    vrma_clip = (
        "stage_peak_groove.vrma"
        if lvl == "peak"
        else ("stage_warmup_sway.vrma" if lvl == "warmup" else "stage_breakdown_pose.vrma")
    )
    return {
        "ok": True,
        "bpm": safe_bpm,
        "camelot_key": key_norm,
        "musical_key": _CAMELOT_KEYS.get(key_norm, ""),
        "harmonic_targets": {
            "same_key": key_norm,
            "energy_up": f"{next_num}{letter}",
            "energy_down": f"{prev_num}{letter}",
            "relative_switch": f"{num}{rel_letter}",
        },
        "timing": {"bar_seconds": bar_s, "eight_bar_phrase_seconds": phrase_s},
        "choreography": {
            "avatar_vrm": (avatar_vrm or "aither-v2").strip(),
            "skeleton_standard": "kimodo-51-bone-vrma",
            "energy": lvl,
            "recommended_vrma_clip": vrma_clip,
            "eq_transition": "3-band bass swap on bar 1 of phrase with 4-bar HPF riser",
        },
    }
