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


def _probe_engines(base_url: str) -> dict[str, Any]:
    url = f"{base_url.rstrip('/')}/api/studio/engines"
    parsed = urllib.parse.urlparse(url)
    ctx = None
    if url.lower().startswith("https://"):
        ctx = ssl.create_default_context()
        if (parsed.hostname or "").lower() in ("127.0.0.1", "localhost", "::1"):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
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
    target = (base_url or os.environ.get("IRIS_STUDIO_URL") or "https://iris.a30.run").rstrip("/")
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

    dur = max(10.0, min(float(duration_s), 120.0))
    safe_bpm = max(40, min(int(bpm), 240))
    scenes_n = max(2, min(int(scene_count), 6))
    beats_per_sec = safe_bpm / 60.0
    sec_per_scene = dur / scenes_n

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
                "start_beat": int(round(t0 * beats_per_sec)),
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
        "aspect_ratio": aspect_ratio if aspect_ratio in ("16:9", "9:16", "1:1") else "16:9",
        "scenes": scenes,
        "iris_studio_generate_music_video_payload": {
            "title": clean_title,
            "music_prompt": mp,
            "visual_prompt": vt,
            "duration": dur,
            "bpm": safe_bpm,
            "aspect_ratio": aspect_ratio if aspect_ratio in ("16:9", "9:16", "1:1") else "16:9",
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
    num = int(m.group(1))
    letter = m.group(2)
    prev_num = 12 if num == 1 else num - 1
    next_num = 1 if num == 12 else num + 1
    rel_letter = "B" if letter == "A" else "A"

    safe_bpm = max(60, min(int(bpm), 200))
    bar_s = round((60.0 / safe_bpm) * 4.0, 3)
    phrase_s = round(bar_s * 8.0, 3)
    lvl = (energy or "peak").strip().lower()
    vrma_clip = (
        "stage_peak_groove.vrma"
        if lvl == "peak"
        else ("stage_warmup_sway.vrma" if lvl == "warmup" else "stage_breakdown_pose.vrma")
    )
    return {
        "ok": True,
        "bpm": safe_bpm,
        "camelot_key": key_norm,
        "harmonic_targets": {
            "same_key": key_norm,
            "energy_up": f"{next_num}{letter}",
            "energy_down": f"{prev_num}{letter}",
            "relative_switch": f"{num}{rel_letter}",
        },
        "timing": {"bar_seconds": bar_s, "eight_bar_phrase_seconds": phrase_s},
        "choreography": {
            "avatar_vrm": (avatar_vrm or "aither-v2").strip(),
            "energy": lvl,
            "recommended_vrma_clip": vrma_clip,
            "eq_transition": "3-band bass swap on bar 1 of phrase with 4-bar HPF riser",
        },
    }
