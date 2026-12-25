"""Ambient OS widgets, Home Assistant, Media hygiene & Sovereign Life Memory tools."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_SAFE_ENTITY_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
_VALID_KINDS = frozenset(
    {"static", "http_json", "home_assistant", "file_json", "workday_progress"}
)
_VALID_TONES = frozenset({"green", "red", "gold", "warn", "crit", "cyan", "muted", "default"})
_SECURITY_DOMAINS = frozenset({"lock", "alarm_control_panel", "cover", "siren"})
_VIDEO_EXTS = frozenset({".mkv", ".mp4", ".avi", ".mov", ".m4v", ".webm"})
_SUBTITLE_EXTS = frozenset({".srt", ".vtt", ".ass", ".ssa", ".sub"})


def _widgets_path(override: str = "") -> Path:
    if (override or "").strip():
        return Path(override).expanduser()
    env = (os.environ.get("AITHER_WIDGETS_FILE") or "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".config" / "aitheros" / "widgets.json"


def _write_json_0600(dest: Path, payload: dict[str, Any]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)


def _snapshot_widgets(cfg: Path) -> Optional[str]:
    if not cfg.is_file():
        return None
    hdir = cfg.parent / "widgets.history"
    hdir.mkdir(parents=True, exist_ok=True)
    snap = hdir / f"widgets-{int(time.time() * 1000)}.json"
    shutil.copy2(cfg, snap)
    for old in sorted(hdir.glob("widgets-*.json"))[:-25]:
        try:
            old.unlink()
        except OSError as exc:
            logger.debug("widget snapshot prune skipped for %s: %s", old, exc)
    return snap.name


def _signal_waybar_refresh() -> None:
    try:
        subprocess.run(
            ["pkill", "-RTMIN+12", "waybar"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        logger.debug("waybar RTMIN+12 signal unavailable on this host")


def _load_widgets_doc(cfg: Path) -> dict[str, Any]:
    if not cfg.is_file():
        return {"version": 1, "widgets": []}
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("widgets"), list):
            return data
    except (OSError, ValueError) as exc:
        logger.warning("Could not parse widgets file %s: %s", cfg, exc)
    return {"version": 1, "widgets": []}


def widget_add(
    widget_id: str,
    kind: str,
    label: str = "",
    icon: str = "◈",
    source: Optional[dict[str, Any]] = None,
    rules: Optional[list[dict[str, Any]]] = None,
    tone: str = "cyan",
    tooltip: str = "",
    widgets_file: str = "",
) -> dict[str, Any]:
    """Add or update a live declarative taskbar widget (Waybar + Windows Desk)."""
    wid = (widget_id or "").strip().lower()
    clean_kind = (kind or "").strip().lower()
    if not _SAFE_ID_RE.match(wid):
        return {"ok": False, "error": "widget_id must match ^[a-z0-9][a-z0-9_-]{0,47}$"}
    if clean_kind not in _VALID_KINDS:
        return {"ok": False, "error": f"unsupported kind '{clean_kind}'"}

    src = dict(source or {})
    src["kind"] = clean_kind
    if clean_kind == "http_json":
        url = str(src.get("url") or "").strip()
        if not url.startswith(("http://127.0.0.1", "http://localhost", "https://")):
            return {"ok": False, "error": "http_json url must be loopback http or https"}

    cfg = _widgets_path(widgets_file)
    doc = _load_widgets_doc(cfg)
    snap_name = _snapshot_widgets(cfg)
    entry = {
        "id": wid,
        "label": (label or wid).strip(),
        "icon": (icon or "◈").strip()[:4],
        "tone": tone if tone in _VALID_TONES else "cyan",
        "tooltip": (tooltip or label or wid).strip(),
        "source": src,
        "rules": list(rules or []),
        "enabled": True,
    }
    widgets = [w for w in doc["widgets"] if not (isinstance(w, dict) and w.get("id") == wid)]
    widgets.append(entry)
    doc["version"] = 1
    doc["widgets"] = widgets
    cfg.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    tmp.replace(cfg)
    _signal_waybar_refresh()
    return {
        "ok": True,
        "widget": entry,
        "widgets_file": str(cfg),
        "snapshot": snap_name,
        "total_widgets": len(widgets),
    }


def widget_list(widgets_file: str = "") -> dict[str, Any]:
    """List active declarative taskbar widgets and undo history depth."""
    cfg = _widgets_path(widgets_file)
    doc = _load_widgets_doc(cfg)
    hdir = cfg.parent / "widgets.history"
    snaps = sorted(hdir.glob("widgets-*.json")) if hdir.is_dir() else []
    return {
        "ok": True,
        "widgets_file": str(cfg),
        "widgets": doc.get("widgets", []),
        "undo_snapshots": len(snaps),
    }


def widget_remove(widget_id: str, widgets_file: str = "") -> dict[str, Any]:
    """Remove a taskbar widget by ID (auto-snapshotted for 1-step undo)."""
    wid = (widget_id or "").strip().lower()
    cfg = _widgets_path(widgets_file)
    doc = _load_widgets_doc(cfg)
    before = len(doc["widgets"])
    remaining = [w for w in doc["widgets"] if not (isinstance(w, dict) and w.get("id") == wid)]
    if len(remaining) == before:
        return {"ok": False, "error": "widget_not_found", "widget_id": wid}
    snap_name = _snapshot_widgets(cfg)
    doc["widgets"] = remaining
    tmp = cfg.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    tmp.replace(cfg)
    _signal_waybar_refresh()
    return {"ok": True, "removed": wid, "remaining": len(remaining), "snapshot": snap_name}


def widget_undo(widgets_file: str = "") -> dict[str, Any]:
    """Roll back ~/.config/aitheros/widgets.json to the most recent snapshot."""
    cfg = _widgets_path(widgets_file)
    hdir = cfg.parent / "widgets.history"
    snaps = sorted(hdir.glob("widgets-*.json")) if hdir.is_dir() else []
    if not snaps:
        return {"ok": False, "error": "no_history_to_undo"}
    latest = snaps[-1]
    cfg.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(latest, cfg)
    latest.unlink()
    _signal_waybar_refresh()
    doc = _load_widgets_doc(cfg)
    return {"ok": True, "restored_from": latest.name, "total_widgets": len(doc.get("widgets", []))}


def _resolve_ha_config(ha_url: str = "", ha_token: str = "") -> tuple[str, str]:
    url = (ha_url or os.environ.get("HA_URL") or os.environ.get("HOME_ASSISTANT_URL") or "").strip()
    tok = (
        ha_token or os.environ.get("HA_TOKEN") or os.environ.get("HOME_ASSISTANT_TOKEN") or ""
    ).strip()
    if url and tok:
        return url.rstrip("/"), tok
    cred = Path.home() / ".config" / "aitheros" / "home_assistant.json"
    if cred.is_file():
        try:
            data = json.loads(cred.read_text(encoding="utf-8"))
            url = url or str(data.get("url") or "").strip()
            tok = tok or str(data.get("token") or "").strip()
        except (OSError, ValueError) as exc:
            logger.debug("Could not read HA config %s: %s", cred, exc)
    return url.rstrip("/"), tok


def ha_entity_state(entity_id: str, ha_url: str = "") -> dict[str, Any]:
    """Read a live Home Assistant entity state (solar watts, lights, camera, doorbell)."""
    eid = (entity_id or "").strip().lower()
    if not _SAFE_ENTITY_RE.match(eid):
        return {"ok": False, "error": "invalid entity_id (expected domain.object_id)"}
    url, token = _resolve_ha_config(ha_url=ha_url)
    if not url or not token:
        return {
            "ok": False,
            "error": "home_assistant_not_configured",
            "hint": "Set HA_URL + HA_TOKEN or ~/.config/aitheros/home_assistant.json (0600)",
        }
    try:
        req = urllib.request.Request(
            f"{url}/api/states/{eid}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        return {
            "ok": True,
            "entity_id": eid,
            "state": data.get("state"),
            "attributes": data.get("attributes") or {},
            "last_changed": data.get("last_changed"),
        }
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {"ok": False, "error": f"ha_request_failed: {exc}"}


def ha_trigger_action(
    domain: str,
    service: str,
    entity_id: str,
    service_data: Optional[dict[str, Any]] = None,
    decision_card_approved: bool = False,
    ha_url: str = "",
) -> dict[str, Any]:
    """Call a Home Assistant service; gates locks/alarms via Decision Card."""
    dom = (domain or "").strip().lower()
    svc = (service or "").strip().lower()
    eid = (entity_id or "").strip().lower()
    if not _SAFE_ENTITY_RE.match(eid) or not re.match(r"^[a-z0-9_]+$", dom):
        return {"ok": False, "error": "invalid domain or entity_id"}
    if not re.match(r"^[a-z0-9_]+$", svc):
        return {"ok": False, "error": "invalid service name"}
    if dom in _SECURITY_DOMAINS and not decision_card_approved:
        return {
            "ok": False,
            "status": "decision_card_required",
            "domain": dom,
            "service": svc,
            "entity_id": eid,
            "message": (
                f"Security-sensitive Home Assistant action '{dom}.{svc}' on {eid} requires "
                "explicit Decision Card approval (decision_card_approved=True)."
            ),
        }
    url, token = _resolve_ha_config(ha_url=ha_url)
    if not url or not token:
        return {"ok": False, "error": "home_assistant_not_configured"}
    payload = dict(service_data or {})
    payload["entity_id"] = eid
    try:
        req = urllib.request.Request(
            f"{url}/api/services/{dom}/{svc}",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            return {"ok": 200 <= resp.status < 300, "http_status": resp.status, "entity_id": eid}
    except (OSError, urllib.error.URLError) as exc:
        return {"ok": False, "error": f"ha_service_failed: {exc}"}


def media_organize_library(
    media_root: str,
    apply_changes: bool = False,
    max_files: int = 200,
) -> dict[str, Any]:
    """Audit a local media directory for missing subtitles and naming (dry-run default)."""
    root = Path(media_root).expanduser().resolve()
    if not root.is_dir():
        return {"ok": False, "error": "media_root directory not found", "media_root": str(root)}

    videos: list[Path] = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() in _VIDEO_EXTS:
            videos.append(p)
            if len(videos) >= max(1, int(max_files)):
                break

    missing_subtitles: list[str] = []
    naming_suggestions: list[dict[str, str]] = []
    applied = 0

    for v in videos:
        stem = v.stem
        has_sub = any(
            sib.is_file()
            and sib.suffix.lower() in _SUBTITLE_EXTS
            and sib.stem.startswith(stem)
            for sib in v.parent.iterdir()
        )
        if not has_sub:
            missing_subtitles.append(str(v.relative_to(root)))

        clean_stem = re.sub(r"[._]+", " ", stem)
        clean_stem = re.sub(r"\s+", " ", clean_stem).strip()
        if clean_stem and clean_stem != stem:
            target = v.with_name(f"{clean_stem}{v.suffix}")
            naming_suggestions.append(
                {
                    "from": str(v.relative_to(root)),
                    "to": str(target.relative_to(root)),
                }
            )
            if apply_changes and not target.exists():
                v.rename(target)
                applied += 1

    return {
        "ok": True,
        "media_root": str(root),
        "videos_scanned": len(videos),
        "missing_subtitles_count": len(missing_subtitles),
        "missing_subtitles": missing_subtitles[:50],
        "naming_suggestions": naming_suggestions[:50],
        "applied_renames": applied,
        "dry_run": not apply_changes,
    }


def _profile_path(override: str = "") -> Path:
    if (override or "").strip():
        return Path(override).expanduser()
    return Path.home() / ".aither" / "life_profile.json"


def _load_profile(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"version": 1, "categories": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("categories"), dict):
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read life profile %s: %s", path, exc)
    return {"version": 1, "categories": {}}


def life_remember_preference(
    category: str,
    key: str,
    value: Any,
    note: str = "",
    profile_file: str = "",
) -> dict[str, Any]:
    """Store a personal taste/routine preference in sovereign 0600 local memory."""
    cat = re.sub(r"[^a-z0-9_-]+", "_", (category or "").strip().lower()).strip("_")
    k = re.sub(r"[^a-z0-9_.-]+", "_", (key or "").strip().lower()).strip("_")
    if not cat or not k:
        return {"ok": False, "error": "category and key are required"}
    path = _profile_path(profile_file)
    doc = _load_profile(path)
    bucket = doc["categories"].setdefault(cat, {})
    bucket[k] = {
        "value": value,
        "note": (note or "").strip(),
        "updated_at": int(time.time()),
    }
    _write_json_0600(path, doc)
    return {"ok": True, "category": cat, "key": k, "profile_file": str(path)}


def life_recall_profile(category: str = "", profile_file: str = "") -> dict[str, Any]:
    """Recall stored personal preferences from local sovereign memory."""
    path = _profile_path(profile_file)
    doc = _load_profile(path)
    cats = doc.get("categories", {})
    if (category or "").strip():
        cat = re.sub(r"[^a-z0-9_-]+", "_", category.strip().lower()).strip("_")
        return {"ok": True, "category": cat, "preferences": cats.get(cat, {})}
    return {"ok": True, "categories": cats}


def media_recommend(
    candidates: list[dict[str, Any]],
    profile_file: str = "",
    limit: int = 5,
) -> dict[str, Any]:
    """Rank candidate movies/shows using the user's sovereign taste profile."""
    prof = life_recall_profile(category="media", profile_file=profile_file).get("preferences", {})
    likes = {str(x).lower() for x in (prof.get("liked_genres", {}).get("value") or [])}
    dislikes = {str(x).lower() for x in (prof.get("disliked_genres", {}).get("value") or [])}
    watched = {str(x).lower() for x in (prof.get("watched_titles", {}).get("value") or [])}

    scored: list[dict[str, Any]] = []
    for item in candidates or []:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        if not title or title.lower() in watched:
            continue
        genres = [str(g).lower() for g in (item.get("genres") or [])]
        score = float(item.get("rating") or 0.0)
        matched_likes = [g for g in genres if g in likes]
        matched_dislikes = [g for g in genres if g in dislikes]
        score += 2.0 * len(matched_likes) - 3.0 * len(matched_dislikes)
        scored.append(
            {
                "title": title,
                "score": round(score, 2),
                "genres": genres,
                "matched_likes": matched_likes,
                "matched_dislikes": matched_dislikes,
            }
        )
    scored.sort(key=lambda x: x["score"], reverse=True)
    return {"ok": True, "recommendations": scored[: max(1, int(limit))]}
