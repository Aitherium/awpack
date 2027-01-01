"""First-party Aither Avatar Forge tool pack backed by AitherAvatars.

Exposes five agent-callable tools:
  - avatar_forge_catalog()      -> GET  /avatars/forge/catalog
  - avatar_forge_create(...)    -> POST /avatars/forge (JSON or multipart with reference image)
  - avatar_forge_status(...)    -> GET  /avatars/forge/{job_id} (optional bounded wait)
  - avatar_forge_debut_live(...) -> POST /avatars/forge/{job_id}/debut
  - avatar_forge_verify_local(...) -> Offline $0 VRM 1.0 GLB + humanoid + SHA-256 verification

Zero external dependencies beyond the Python standard library.
Never logs, prints, or echoes bearer credentials.
"""

from __future__ import annotations

import hashlib
import json
import logging
import mimetypes
import os
import re
import ssl
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger("awpack.avatar_forge")

DEFAULT_AVATARS_URL = "https://app.aitherium.com/api/avatars"
USER_AGENT = "awpack-avatar-forge/0.1.0"
SPEC_SCHEMA = "aither.avatar.forge.spec/1"

DEFAULT_TIMEOUT_S = 30.0
CREATE_TIMEOUT_S = 60.0
DEBUT_TIMEOUT_S = 45.0
MAX_IMAGE_BYTES = 10 * 1024 * 1024  # 10 MiB

HAIR_STYLES = frozenset(
    {"split_wavy_bob", "long_straight", "twin_tails", "short_layered", "wolf_cut"}
)
HAIR_DYE_MODES = frozenset({"solid", "split", "ombre"})
OUTFIT_TEMPLATES = frozenset(
    {"sailor_uniform", "streetwear_hoodie", "techwear_jacket", "fantasy_tunic"}
)
APPENDAGES = frozenset(
    {"angel_wings", "demon_wings", "cyber_wings", "cat_ears", "fox_tail", "halo"}
)
MAX_APPENDAGES = 3
ALLOWED_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp"})
TERMINAL_JOB_STATUSES = frozenset(
    {"published", "completed", "succeeded", "failed", "error", "cancelled", "canceled"}
)

_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")

# ── VRM 1.0 / GLB v2 constants (matches check_vrm_humanoid.py VRM001-VRM004) ──
_GLB_MAGIC = 0x46546C67  # b"glTF"
_CHUNK_JSON = 0x4E4F534A  # b"JSON"

_REQUIRED_HUMANOID_BONES: Tuple[str, ...] = (
    "hips",
    "spine",
    "head",
    "leftUpperArm",
    "leftLowerArm",
    "leftHand",
    "rightUpperArm",
    "rightLowerArm",
    "rightHand",
    "leftUpperLeg",
    "leftLowerLeg",
    "leftFoot",
    "rightUpperLeg",
    "rightLowerLeg",
    "rightFoot",
)

_HUMANOID_PARENT: Dict[str, str] = {
    "spine": "hips",
    "chest": "spine",
    "upperChest": "chest",
    "neck": "upperChest",
    "head": "neck",
    "leftEye": "head",
    "rightEye": "head",
    "jaw": "head",
    "leftUpperLeg": "hips",
    "leftLowerLeg": "leftUpperLeg",
    "leftFoot": "leftLowerLeg",
    "leftToes": "leftFoot",
    "rightUpperLeg": "hips",
    "rightLowerLeg": "rightUpperLeg",
    "rightFoot": "rightLowerLeg",
    "rightToes": "rightFoot",
    "leftShoulder": "upperChest",
    "leftUpperArm": "leftShoulder",
    "leftLowerArm": "leftUpperArm",
    "leftHand": "leftLowerArm",
    "rightShoulder": "upperChest",
    "rightUpperArm": "rightShoulder",
    "rightLowerArm": "rightUpperArm",
    "rightHand": "rightLowerArm",
}
for _side in ("left", "right"):
    _hand = f"{_side}Hand"
    _HUMANOID_PARENT[f"{_side}ThumbMetacarpal"] = _hand
    _HUMANOID_PARENT[f"{_side}ThumbProximal"] = f"{_side}ThumbMetacarpal"
    _HUMANOID_PARENT[f"{_side}ThumbDistal"] = f"{_side}ThumbProximal"
    for _finger in ("Index", "Middle", "Ring", "Little"):
        _HUMANOID_PARENT[f"{_side}{_finger}Proximal"] = _hand
        _HUMANOID_PARENT[f"{_side}{_finger}Intermediate"] = f"{_side}{_finger}Proximal"
        _HUMANOID_PARENT[f"{_side}{_finger}Distal"] = f"{_side}{_finger}Intermediate"


# ── Configuration, Auth & Transport Helpers ───────────────────────────────────


def _avatars_base_url() -> str:
    """Resolve the AitherAvatars base URL from ``AITHER_AVATARS_URL``."""
    raw = (os.environ.get("AITHER_AVATARS_URL") or DEFAULT_AVATARS_URL).strip()
    return (raw or DEFAULT_AVATARS_URL).rstrip("/")


def _forge_url(suffix: str = "") -> str:
    """Build a forge endpoint URL supporting both direct :8368 and /api/avatars proxy bases."""
    base = _avatars_base_url()
    clean_suffix = suffix if not suffix or suffix.startswith("/") else f"/{suffix}"
    if base.endswith("/api/avatars") or base.endswith("/avatars"):
        return f"{base}/forge{clean_suffix}"
    return f"{base}/avatars/forge{clean_suffix}"


def _extract_token_from_doc(doc: Any) -> str:
    if not isinstance(doc, dict):
        return ""
    for key in ("access_token", "api_token", "token", "bearer_token"):
        val = doc.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for section in ("aitherium", "aither", "cloud", "portal", "auth"):
        nested = doc.get(section)
        if isinstance(nested, dict):
            tok = _extract_token_from_doc(nested)
            if tok:
                return tok
    return ""


def _resolve_bearer_token() -> str:
    """Resolve bearer token from env or ``~/.aither/auth.json`` without ever printing it."""
    for env_key in ("AITHER_API_TOKEN", "AITHER_BEARER_TOKEN"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            return val

    candidates: List[Path] = []
    explicit = (os.environ.get("AITHER_AUTH_FILE") or "").strip()
    if explicit:
        candidates.append(Path(explicit).expanduser())
    aither_home = Path(os.environ.get("AITHER_HOME") or (Path.home() / ".aither")).expanduser()
    candidates.extend([aither_home / "auth.json", aither_home / "tui" / "auth.json"])

    for path in candidates:
        if not path.is_file():
            continue
        try:
            raw = path.read_text(encoding="utf-8", errors="replace").strip()
            if not raw:
                continue
            doc = json.loads(raw)
        except (OSError, ValueError):
            continue
        token = _extract_token_from_doc(doc)
        if token:
            return token
    return ""


def _scrub(text: str, secret: str) -> str:
    if not text:
        return ""
    out = text
    if secret and len(secret) >= 4:
        out = out.replace(secret, "[REDACTED]")
    return out


def _scrub_obj(obj: Any, secret: str) -> Any:
    if not secret or len(secret) < 4:
        return obj
    if isinstance(obj, str):
        return _scrub(obj, secret)
    if isinstance(obj, dict):
        return {k: _scrub_obj(v, secret) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_obj(v, secret) for v in obj]
    return obj


def _ssl_context(url: str) -> Optional[ssl.SSLContext]:
    if not url.lower().startswith("https://"):
        return None
    ca_file = (
        os.environ.get("AITHER_CA_BUNDLE")
        or os.environ.get("SSL_CERT_FILE")
        or os.environ.get("REQUESTS_CA_BUNDLE")
        or ""
    ).strip()
    if ca_file and Path(ca_file).is_file():
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def _request_http(
    method: str,
    url: str,
    *,
    json_body: Optional[Dict[str, Any]] = None,
    raw_body: Optional[bytes] = None,
    content_type: Optional[str] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Perform an authenticated HTTP request returning a structured dict (never raises)."""
    token = _resolve_bearer_token()
    headers: Dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    body_bytes: Optional[bytes] = raw_body
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif content_type:
        headers["Content-Type"] = content_type

    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    ctx = _ssl_context(url)

    status_code = 0
    raw_resp = b""
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout_s) as resp:
            status_code = int(getattr(resp, "status", 200) or 200)
            raw_resp = resp.read()
    except urllib.error.HTTPError as exc:
        status_code = int(exc.code)
        try:
            raw_resp = exc.read()
        except Exception:  # noqa: BLE001
            raw_resp = b""
    except urllib.error.URLError as exc:
        reason = _scrub(str(getattr(exc, "reason", exc)), token)
        return {
            "ok": False,
            "error": f"Cannot reach AitherAvatars at {url}: {reason}",
            "endpoint": url,
            "hint": "Verify AITHER_AVATARS_URL or start AitherAvatars (:8368).",
        }
    except TimeoutError:
        return {
            "ok": False,
            "error": f"Request timed out after {timeout_s}s calling {method} {url}",
            "endpoint": url,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "error": _scrub(f"{type(exc).__name__}: {exc}", token),
            "endpoint": url,
        }

    text = raw_resp.decode("utf-8", errors="replace")
    parsed: Any = None
    if text.strip():
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None

    if 200 <= status_code < 300:
        if isinstance(parsed, dict):
            if "ok" not in parsed:
                return {"ok": True, "status_code": status_code, **parsed}
            return parsed
        if parsed is None:
            if status_code == 204 or not text.strip():
                return {"ok": True, "status_code": status_code}
            return {
                "ok": False,
                "status_code": status_code,
                "error": f"AitherAvatars returned non-JSON response (HTTP {status_code})",
                "endpoint": url,
            }
        return {"ok": True, "status_code": status_code, "data": parsed}

    detail = ""
    extra: Dict[str, Any] = {}
    if isinstance(parsed, dict):
        extra = _scrub_obj(dict(parsed), token)
        detail = str(
            extra.get("error") or extra.get("detail") or extra.get("message") or ""
        ).strip()
    if not detail:
        detail = _scrub(text.strip()[:400], token) or f"HTTP {status_code}"
    else:
        detail = _scrub(detail, token)

    out: Dict[str, Any] = {
        **extra,
        "ok": False,
        "status_code": status_code,
        "error": f"AitherAvatars HTTP {status_code}: {detail}",
        "endpoint": url,
    }
    return out


def _encode_multipart(
    fields: Dict[str, str],
    file_field: str,
    filename: str,
    file_bytes: bytes,
    mime_type: str,
) -> Tuple[bytes, str]:
    boundary = f"----AitherAvatarForge{uuid.uuid4().hex}"
    chunks: List[bytes] = []
    for key, value in fields.items():
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
        chunks.append(value.encode("utf-8"))
        chunks.append(b"\r\n")

    safe_filename = re.sub(r'["\r\n\\]', "_", filename) or "reference.png"
    chunks.append(f"--{boundary}\r\n".encode("utf-8"))
    chunks.append(
        (
            f'Content-Disposition: form-data; name="{file_field}"; '
            f'filename="{safe_filename}"\r\n'
            f"Content-Type: {mime_type}\r\n\r\n"
        ).encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def _normalize_appendages(appendages: Any) -> Tuple[List[str], Optional[str]]:
    if appendages is None or appendages == "":
        return [], None
    if isinstance(appendages, str):
        raw_items = [part.strip() for part in appendages.split(",") if part.strip()]
    elif isinstance(appendages, (list, tuple, set)):
        raw_items = [str(item).strip() for item in appendages if str(item).strip()]
    else:
        return [], "appendages must be a list of appendage ids or comma-separated string"

    cleaned: List[str] = []
    for item in raw_items:
        if item not in APPENDAGES:
            return [], (f"unsupported appendage {item!r}; allowed: {', '.join(sorted(APPENDAGES))}")
        if item not in cleaned:
            cleaned.append(item)
    if len(cleaned) > MAX_APPENDAGES:
        return [], f"at most {MAX_APPENDAGES} appendages allowed, got {len(cleaned)}"
    return cleaned, None


def _validate_job_id(job_id: str) -> Tuple[str, Optional[str]]:
    clean = str(job_id or "").strip()
    if not clean or not _JOB_ID_RE.match(clean):
        return "", "job_id must match ^[A-Za-z0-9_-]{4,64}$"
    return clean, None


# ── Tool 1: Catalog ───────────────────────────────────────────────────────────


def avatar_forge_catalog() -> Dict[str, Any]:
    """List Avatar Forge templates, appendages, pricing, and blob storage backend.

    Calls ``GET /avatars/forge/catalog`` on AitherAvatars (configured via
    ``AITHER_AVATARS_URL``, default ``https://app.aitherium.com/api/avatars``).
    Use this before forging to discover valid hair styles, dye modes, outfits,
    appendages, credit costs, and storage capabilities.
    """
    return _request_http("GET", _forge_url("/catalog"), timeout_s=DEFAULT_TIMEOUT_S)


# ── Tool 2: Create Forge Job ──────────────────────────────────────────────────


def avatar_forge_create(
    name: str,
    prompt: str = "",
    image_path: str = "",
    hair_style: str = "split_wavy_bob",
    hair_dye_mode: str = "split",
    hair_primary: str = "#2868D8",
    hair_secondary: str = "#F7D34C",
    outfit: str = "sailor_uniform",
    appendages: Optional[Sequence[str]] = None,
    set_active: bool = True,
) -> Dict[str, Any]:
    """Submit an async VRM 1.0 avatar forge job to AitherAvatars (``POST /avatars/forge``).

    Builds a strict ``aither.avatar.forge.spec/1`` request (always ``rating: "general"``).
    When ``image_path`` is supplied, uploads the local PNG/JPG/WebP reference photo
    (<= 10 MiB) as ``multipart/form-data`` alongside the spec JSON; otherwise posts JSON.

    Args:
        name: Display name for the forged avatar (required).
        prompt: Optional natural-language styling brief.
        image_path: Optional local path to a PNG, JPEG, or WebP reference image (<= 10 MiB).
        hair_style: One of split_wavy_bob, long_straight, twin_tails, short_layered, wolf_cut.
        hair_dye_mode: One of solid, split, ombre.
        hair_primary: Primary hair color as ``#RRGGBB``.
        hair_secondary: Secondary hair color as ``#RRGGBB``.
        outfit: One of sailor_uniform, streetwear_hoodie, techwear_jacket, fantasy_tunic.
        appendages: Optional 0-3 appendages from angel_wings, demon_wings, cyber_wings,
            cat_ears, fox_tail, halo.
        set_active: Set the forged VRM 1.0 as active in the caller's library on completion.
    """
    clean_name = str(name or "").strip()
    if not clean_name:
        return {"ok": False, "error": "name is required"}
    if len(clean_name) > 80:
        return {"ok": False, "error": "name must be <= 80 characters"}

    clean_style = str(hair_style or "").strip()
    if clean_style not in HAIR_STYLES:
        return {
            "ok": False,
            "error": (
                f"invalid hair_style {clean_style!r}; allowed: {', '.join(sorted(HAIR_STYLES))}"
            ),
        }

    clean_dye = str(hair_dye_mode or "").strip()
    if clean_dye not in HAIR_DYE_MODES:
        return {
            "ok": False,
            "error": (
                f"invalid hair_dye_mode {clean_dye!r}; allowed: {', '.join(sorted(HAIR_DYE_MODES))}"
            ),
        }

    p_hex = str(hair_primary or "").strip().upper()
    s_hex = str(hair_secondary or "").strip().upper()
    if not _HEX_COLOR_RE.match(p_hex):
        return {"ok": False, "error": f"hair_primary must be #RRGGBB, got {hair_primary!r}"}
    if not _HEX_COLOR_RE.match(s_hex):
        return {"ok": False, "error": f"hair_secondary must be #RRGGBB, got {hair_secondary!r}"}

    clean_outfit = str(outfit or "").strip()
    if clean_outfit not in OUTFIT_TEMPLATES:
        return {
            "ok": False,
            "error": (
                f"invalid outfit {clean_outfit!r}; allowed: {', '.join(sorted(OUTFIT_TEMPLATES))}"
            ),
        }

    clean_appendages, app_err = _normalize_appendages(appendages)
    if app_err:
        return {"ok": False, "error": app_err}

    spec: Dict[str, Any] = {
        "schema": SPEC_SCHEMA,
        "name": clean_name,
        "prompt": str(prompt or "").strip(),
        "rating": "general",
        "hair": {
            "style": clean_style,
            "dye_mode": clean_dye,
            "primary_color": p_hex,
            "secondary_color": s_hex,
        },
        "outfit": {
            "template": clean_outfit,
        },
        "appendages": clean_appendages,
    }

    url = _forge_url("")
    clean_img = str(image_path or "").strip()
    if clean_img:
        img = Path(clean_img).expanduser()
        if not img.is_file():
            return {"ok": False, "error": f"reference image not found: {img}"}
        if img.suffix.lower() not in ALLOWED_IMAGE_EXTS:
            return {
                "ok": False,
                "error": (
                    f"unsupported image extension {img.suffix!r}; "
                    f"allowed: {', '.join(sorted(ALLOWED_IMAGE_EXTS))}"
                ),
            }
        try:
            size = img.stat().st_size
            if size <= 0:
                return {"ok": False, "error": f"reference image is empty: {img}"}
            if size > MAX_IMAGE_BYTES:
                return {
                    "ok": False,
                    "error": f"reference image exceeds 10 MiB limit ({size} bytes)",
                }
            img_bytes = img.read_bytes()
        except OSError as exc:
            return {"ok": False, "error": f"failed reading reference image: {exc}"}

        mime = mimetypes.guess_type(img.name)[0] or "application/octet-stream"
        body, content_type = _encode_multipart(
            fields={
                "spec": json.dumps(spec),
                "set_active": "true" if set_active else "false",
            },
            file_field="file",
            filename=img.name,
            file_bytes=img_bytes,
            mime_type=mime,
        )
        return _request_http(
            "POST",
            url,
            raw_body=body,
            content_type=content_type,
            timeout_s=CREATE_TIMEOUT_S,
        )

    return _request_http(
        "POST",
        url,
        json_body={"spec": spec, "set_active": bool(set_active)},
        timeout_s=CREATE_TIMEOUT_S,
    )


# ── Tool 3: Job Status / Poll ─────────────────────────────────────────────────


def avatar_forge_status(
    job_id: str,
    wait: bool = False,
    timeout_s: int = 180,
) -> Dict[str, Any]:
    """Inspect or poll an Avatar Forge job for stage progress, QA report, and awseal receipt.

    Calls ``GET /avatars/forge/{job_id}``. When ``wait=True``, polls until the job reaches
    a terminal state (``published`` / ``failed``) or ``timeout_s`` seconds elapse.
    """
    clean_id, err = _validate_job_id(job_id)
    if err:
        return {"ok": False, "error": err}

    try:
        max_wait = max(1, min(int(timeout_s), 600))
    except (TypeError, ValueError):
        return {"ok": False, "error": f"timeout_s must be an integer, got {timeout_s!r}"}

    url = _forge_url(f"/{urllib.parse.quote(clean_id, safe='')}")
    deadline = time.monotonic() + max_wait
    poll_interval = 1.0
    polls = 0

    while True:
        polls += 1
        res = _request_http("GET", url, timeout_s=DEFAULT_TIMEOUT_S)
        if not res.get("ok"):
            return res

        job = res.get("job") if isinstance(res.get("job"), dict) else res
        status = str(job.get("status") or "").strip().lower()
        if not wait or status in TERMINAL_JOB_STATUSES:
            return res

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "ok": False,
                "timed_out": True,
                "job_id": clean_id,
                "status": status or "unknown",
                "polls": polls,
                "last_response": res,
                "error": (
                    f"Timed out after {max_wait}s waiting for forge job {clean_id} "
                    f"(last status: {status or 'unknown'})"
                ),
            }
        time.sleep(min(poll_interval, remaining))
        poll_interval = min(poll_interval * 1.5, 5.0)


# ── Tool 4: Debut Live ────────────────────────────────────────────────────────


def avatar_forge_debut_live(job_id: str) -> Dict[str, Any]:
    """1-click debut a published general-rated forged avatar onto ``live.agentvs.ai``.

    Calls ``POST /avatars/forge/{job_id}/debut`` on AitherAvatars and returns the
    debut slug and live stage URL.
    """
    clean_id, err = _validate_job_id(job_id)
    if err:
        return {"ok": False, "error": err}

    url = _forge_url(f"/{urllib.parse.quote(clean_id, safe='')}/debut")
    return _request_http("POST", url, json_body={}, timeout_s=DEBUT_TIMEOUT_S)


# ── Tool 5: Offline $0 VRM 1.0 Verification ───────────────────────────────────


def _read_glb_json(data: bytes) -> Dict[str, Any]:
    if len(data) < 20:
        raise ValueError("file is shorter than a 20-byte GLB v2 header")
    magic, version, total_length = struct.unpack_from("<III", data, 0)
    if magic != _GLB_MAGIC:
        raise ValueError("not a GLB file (missing 'glTF' magic header)")
    if version != 2:
        raise ValueError(f"unsupported GLB version {version} (expected 2)")
    if total_length > len(data):
        raise ValueError(
            f"truncated GLB file: header declares {total_length} bytes, file has {len(data)}"
        )
    chunk_len, chunk_type = struct.unpack_from("<II", data, 12)
    if chunk_type != _CHUNK_JSON:
        raise ValueError("first GLB chunk is not JSON")
    if 20 + chunk_len > len(data):
        raise ValueError("GLB JSON chunk extends past end of file")
    return json.loads(data[20 : 20 + chunk_len].decode("utf-8"))


def _is_ancestor(parents: Dict[int, int], ancestor: int, node: int) -> bool:
    seen = set()
    cur = parents.get(node)
    while cur is not None and cur not in seen:
        if cur == ancestor:
            return True
        seen.add(cur)
        cur = parents.get(cur)
    return False


def avatar_forge_verify_local(vrm_path: str) -> Dict[str, Any]:
    """Verify a local VRM 1.0 file offline at $0 (GLB v2, humanoid bones, hierarchy, skin, SHA).

    Runs entirely offline using Python's standard library without network or GPU calls.
    Matches AitherOS ``check_vrm_humanoid.py`` (VRM001-VRM004) so files that pass here
    are guaranteed structurally valid for ``@pixiv/three-vrm`` and ``live.agentvs.ai``.
    """
    clean_path = str(vrm_path or "").strip()
    if not clean_path:
        return {"ok": False, "error": "vrm_path is required", "violations": ["VRM000 empty path"]}

    path = Path(clean_path).expanduser()
    if not path.is_file():
        return {
            "ok": False,
            "path": str(path),
            "error": f"VRM file not found: {path}",
            "violations": [f"VRM000 file not found: {path}"],
        }

    try:
        data = path.read_bytes()
    except OSError as exc:
        return {
            "ok": False,
            "path": str(path),
            "error": f"failed reading VRM file: {exc}",
            "violations": [f"VRM000 unreadable file: {exc}"],
        }

    sha256 = hashlib.sha256(data).hexdigest()
    size_bytes = len(data)

    try:
        gltf = _read_glb_json(data)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "path": str(path),
            "bytes": size_bytes,
            "sha256": sha256,
            "error": str(exc),
            "violations": [f"VRM001 {exc}"],
        }

    violations: List[str] = []
    extensions = gltf.get("extensions") or {}
    vrm = extensions.get("VRMC_vrm")
    if not isinstance(vrm, dict):
        violations.append("VRM001 missing extensions.VRMC_vrm (not a VRM 1.0 file)")
        return {
            "ok": False,
            "path": str(path),
            "bytes": size_bytes,
            "sha256": sha256,
            "glb_version": 2,
            "vrm_spec_version": None,
            "violations": violations,
            "error": violations[0],
        }

    spec_version = str(vrm.get("specVersion") or "")
    if not spec_version.startswith("1."):
        violations.append(f"VRM001 specVersion {spec_version!r}, expected 1.x")

    nodes = gltf.get("nodes") or []
    human_bones = (vrm.get("humanoid") or {}).get("humanBones") or {}
    node_of: Dict[str, int] = {}
    if isinstance(human_bones, dict):
        for bone_name, entry in human_bones.items():
            idx = entry.get("node") if isinstance(entry, dict) else None
            if not isinstance(idx, int) or not (0 <= idx < len(nodes)):
                violations.append(
                    f"VRM002 humanoid bone {bone_name} points at invalid node {idx!r} "
                    f"({len(nodes)} nodes)"
                )
                continue
            node_of[bone_name] = idx
    else:
        violations.append("VRM002 humanoid.humanBones is not a mapping")

    missing_required = [b for b in _REQUIRED_HUMANOID_BONES if b not in node_of]
    if missing_required:
        violations.append(
            f"VRM002 required humanoid bone(s) missing: {', '.join(missing_required)}"
        )

    parents: Dict[int, int] = {}
    for i, node in enumerate(nodes):
        if isinstance(node, dict):
            for child in node.get("children") or []:
                if isinstance(child, int):
                    parents[child] = i

    for bone, idx in node_of.items():
        parent_bone = _HUMANOID_PARENT.get(bone)
        while parent_bone is not None and parent_bone not in node_of:
            parent_bone = _HUMANOID_PARENT.get(parent_bone)
        if parent_bone is None:
            continue
        if not _is_ancestor(parents, node_of[parent_bone], idx):
            violations.append(
                f"VRM003 {bone} (node {idx}) is not a descendant of {parent_bone} "
                f"(node {node_of[parent_bone]})"
            )

    skins = gltf.get("skins") or []
    if not skins:
        violations.append("VRM004 no skins present (humanoid drives no mesh)")

    spring_ext = extensions.get("VRMC_springBone") or {}
    spring_chains = spring_ext.get("springs") if isinstance(spring_ext, dict) else []
    spring_joints = (
        sum(len(s.get("joints") or []) for s in spring_chains if isinstance(s, dict))
        if isinstance(spring_chains, list)
        else 0
    )

    expr_ext = vrm.get("expressions") or {}
    preset_exprs = (
        sorted(expr_ext.get("preset", {}).keys())
        if isinstance(expr_ext, dict) and isinstance(expr_ext.get("preset"), dict)
        else []
    )
    custom_exprs = (
        sorted(expr_ext.get("custom", {}).keys())
        if isinstance(expr_ext, dict) and isinstance(expr_ext.get("custom"), dict)
        else []
    )

    meshes = gltf.get("meshes") or []
    morph_target_count = 0
    for mesh in meshes:
        if isinstance(mesh, dict):
            for prim in mesh.get("primitives") or []:
                if isinstance(prim, dict) and isinstance(prim.get("targets"), list):
                    morph_target_count = max(morph_target_count, len(prim["targets"]))

    meta = vrm.get("meta") if isinstance(vrm.get("meta"), dict) else {}
    return {
        "ok": len(violations) == 0,
        "path": str(path),
        "bytes": size_bytes,
        "sha256": sha256,
        "glb_version": 2,
        "vrm_spec_version": spec_version,
        "name": meta.get("name"),
        "authors": meta.get("authors") or [],
        "modification": meta.get("modification"),
        "license_url": meta.get("licenseUrl"),
        "humanoid_bone_count": len(node_of),
        "required_bones_ok": len(missing_required) == 0,
        "missing_required_bones": missing_required,
        "skin_count": len(skins),
        "mesh_count": len(meshes),
        "morph_target_count": morph_target_count,
        "spring_bone_chains": len(spring_chains) if isinstance(spring_chains, list) else 0,
        "spring_bone_joints": spring_joints,
        "expression_presets": preset_exprs,
        "expression_custom_count": len(custom_exprs),
        "violations": violations,
    }
