"""Model-facing tools for the ``proton-dev`` first-party awdk agent pack.

Covers the Proton for Developers stack on AitherOS / ``awdk``:
  - ``proton_pass_status``       -- non-secret CLI/session/vault/agent PAT health + expiry
  - ``proton_pass_list``         -- list vaults or safe item metadata (NEVER secrets)
  - ``proton_pass_get_secret``   -- fetch one ``pass://vault/item/field`` with mandatory
                                    ``reason`` (<=300 chars) and hard refusal of
                                    ``Aither-Breakglass`` / ``PROTON_PASS_BREAKGLASS_VAULT``
  - ``proton_pass_mirror_sync``  -- invoke ``adk.sync.targets.sync_targets`` (redacted JSON)
  - ``proton_pass_agent_audit``  -- ``pass-cli agent monitor`` E2EE audit summary
  - ``proton_drive_list``        -- live ``proton-drive filesystem list <path> --json``
  - ``proton_drive_upload``      -- native ``proton-drive filesystem upload`` with
                                    merge + create-new-revision conflict strategies
  - ``proton_escrow_status``     -- non-destructive RKE004 + SK004 SHA-256 escrow checks
  - ``proton_lumo_chat``         -- Swiss zero-training Proton Lumo API chat completions

Security invariants (NON-NEGOTIABLE):
  - Secret values, PATs, encryption keys, and API keys are NEVER placed on CLI ``argv``.
  - ``proton_pass_list`` NEVER invokes ``--show-secrets`` and returns allowlisted metadata only.
  - ``proton_pass_get_secret`` requires a non-empty ``reason`` (<=300 chars) passed via
    ``PROTON_PASS_AGENT_REASON`` env and hard-refuses break-glass vaults.
  - Every tool returns structured JSON and fails soft rather than raising unhandled errors.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("awpack.proton_dev")

DEFAULT_MIRROR_VAULT = "AitherSecrets-Mirror"
DEFAULT_BREAKGLASS_VAULT = "Aither-Breakglass"
DEFAULT_AGENT_NAME = "aither-secrets-mirror"
DEFAULT_DRIVE_PATH = "/my-files"
DEFAULT_ESCROW_DIR = "/my-files/AitherEscrow"
DEFAULT_LUMO_URL = "https://lumo-api.proton.me/v1/chat/completions"
DEFAULT_LUMO_MODEL = "lumo-max"
MAX_AGENT_REASON_LEN = 300
PAT_EXPIRY_WARN_DAYS = 30.0

# Fields that must NEVER be surfaced in metadata listings or audit summaries.
_SENSITIVE_FIELD_KEYS: frozenset[str] = frozenset({
    "password",
    "passphrase",
    "secret",
    "secret_value",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "private_key",
    "totp",
    "totp_uri",
    "note",
    "hidden",
    "value",
    "pat",
    "pat_token",
    "encryption_key",
})

_OUTCOME_ALLOWED_KEYS: tuple[str, ...] = (
    "vault_key",
    "target_kind",
    "destination",
    "target_name",
    "provider",
    "status",
    "scope_status",
    "scopes",
    "message",
)


def _json_out(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True)


def _sanitize_error(text: str, redact: Sequence[str] = ()) -> str:
    """Strip any secret substrings and cap diagnostic lines safely."""
    out = text or ""
    for secret in redact:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "[REDACTED]")
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    summary = lines[-1] if lines else ""
    if len(summary) > 240:
        summary = summary[:237] + "..."
    return summary


def _parse_json_lenient(text: str) -> Any:
    """Parse JSON from CLI stdout, tolerating leading/trailing non-JSON lines."""
    stripped = (text or "").strip()
    if not stripped:
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError as exc:
        logger.debug("Lenient JSON parse retrying after full-payload decode error: %s", exc)
    # Handle JSON arrays/objects preceded by warning lines.
    for idx, ch in enumerate(stripped):
        if ch in ("{", "["):
            try:
                return json.loads(stripped[idx:])
            except json.JSONDecodeError:
                continue
    for line in reversed(stripped.splitlines()):
        cand = line.strip()
        if cand.startswith(("{", "[")):
            try:
                return json.loads(cand)
            except json.JSONDecodeError:
                continue
    return None


def _resolve_binary(env_vars: Sequence[str], binary_name: str) -> str | None:
    """Locate an executable via explicit env override, PATH, or ~/.local/bin."""
    for var in env_vars:
        raw = os.environ.get(var, "").strip()
        if raw:
            p = Path(raw).expanduser()
            if p.is_file() and os.access(str(p), os.X_OK):
                return str(p)
            return None

    which_hit = shutil.which(binary_name)
    if which_hit:
        return which_hit

    local_bin = Path.home() / ".local" / "bin" / binary_name
    if local_bin.is_file() and os.access(str(local_bin), os.X_OK):
        return str(local_bin)
    return None


def _find_pass_cli() -> str | None:
    return _resolve_binary(("PROTON_PASS_CLI_BIN", "PASS_CLI_BIN"), "pass-cli")


def _find_proton_drive() -> str | None:
    return _resolve_binary(("PROTON_DRIVE_BIN",), "proton-drive")


def _mirror_vault_name() -> str:
    return (
        os.environ.get("PROTON_PASS_MIRROR_VAULT", "").strip()
        or DEFAULT_MIRROR_VAULT
    )


def _breakglass_vault_name() -> str:
    return (
        os.environ.get("PROTON_PASS_BREAKGLASS_VAULT", "").strip()
        or DEFAULT_BREAKGLASS_VAULT
    )


def _forbidden_breakglass_names() -> frozenset[str]:
    """Return casefolded vault names hard-refused for automated secret reads."""
    names = {DEFAULT_BREAKGLASS_VAULT.casefold()}
    configured = os.environ.get("PROTON_PASS_BREAKGLASS_VAULT", "").strip()
    if configured:
        names.add(configured.casefold())
    return frozenset(names)


def _validate_reason(reason: str) -> tuple[str | None, str | None]:
    """Validate mandatory PROTON_PASS_AGENT_REASON (non-empty, <= 300 chars)."""
    cleaned = " ".join(str(reason or "").split()).strip()
    if not cleaned:
        return (
            None,
            (
                "reason is required: supply a concise non-empty audit reason "
                f"(<= {MAX_AGENT_REASON_LEN} chars) for PROTON_PASS_AGENT_REASON"
            ),
        )
    if len(cleaned) > MAX_AGENT_REASON_LEN:
        return (
            None,
            (
                f"reason exceeds {MAX_AGENT_REASON_LEN} characters "
                f"(got {len(cleaned)})"
            ),
        )
    return cleaned, None


def _build_pass_env(*, reason: str | None = None) -> dict[str, str]:
    """Build subprocess environment for ``pass-cli`` (zero argv secrets)."""
    env = dict(os.environ)
    env["PROTON_PASS_DISABLE_TELEMETRY"] = "1"
    env["PROTON_PASS_NO_UPDATE_CHECK"] = "1"
    if reason is not None:
        env["PROTON_PASS_AGENT_REASON"] = reason
    return env


def _build_drive_env() -> dict[str, str]:
    """Build subprocess environment for ``proton-drive`` defaulting store to ``pass``."""
    env = dict(os.environ)
    if not env.get("PROTON_DRIVE_CREDENTIALS_STORE", "").strip():
        alt = env.get("AITHER_PROTON_DRIVE_CREDENTIALS_STORE", "").strip()
        env["PROTON_DRIVE_CREDENTIALS_STORE"] = alt or "pass"
    return env


def _run_subprocess(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: float = 45.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
        env=env,
    )


def _normalize_drive_path(raw_path: str, *, default: str) -> tuple[str | None, str | None]:
    """Normalize and validate a POSIX Proton Drive path (rejecting traversal)."""
    val = (raw_path or "").strip().replace("\\", "/")
    if not val:
        val = default
    if any(ch in val for ch in ("\x00", "\r", "\n")):
        return None, "invalid control characters in Proton Drive path"
    if not val.startswith("/"):
        val = "/" + val
    while "//" in val:
        val = val.replace("//", "/")
    if val != "/":
        val = val.rstrip("/")
    segments = [seg for seg in val.split("/") if seg]
    if any(seg in (".", "..") for seg in segments):
        return None, f"path traversal segment not allowed in Proton Drive path: {raw_path!r}"
    return val, None


def _parse_pass_uri(uri: str) -> tuple[tuple[str, str, str] | None, str | None]:
    """Parse ``pass://<vault>/<item>/<field>`` strictly into 3 non-empty components."""
    raw = (uri or "").strip()
    if not raw:
        return None, "uri is required (expected format: pass://<vault>/<item>/<field>)"
    if any(ch in raw for ch in ("\x00", "\r", "\n")):
        return None, "uri contains invalid control characters"
    if not raw.startswith("pass://"):
        return None, f"uri must start with 'pass://' (got {raw!r})"

    rest = raw[len("pass://"):]
    parts = rest.split("/")
    if len(parts) != 3:
        return (
            None,
            (
                "uri must specify exactly vault, item, and single field: "
                "pass://<vault>/<item>/<field>"
            ),
        )

    decoded = [urllib.parse.unquote(p).strip() for p in parts]
    vault, item, field = decoded[0], decoded[1], decoded[2]
    if not vault or not item or not field:
        return (
            None,
            (
                "uri vault, item, and field segments must all be non-empty: "
                "pass://<vault>/<item>/<field>"
            ),
        )
    if any(seg in (".", "..") for seg in (vault, item, field)):
        return None, "uri segments must not contain path traversal tokens"
    return (vault, item, field), None


def _looks_like_opaque_id(value: str) -> bool:
    """Heuristic for base64/opaque Proton Pass share_id / item_id tokens."""
    if value.endswith("=") and len(value) >= 16:
        return True
    return len(value) >= 40 and " " not in value


def _extract_vault_list(parsed: Any) -> list[dict[str, Any]]:
    if isinstance(parsed, dict) and isinstance(parsed.get("vaults"), list):
        return [v for v in parsed["vaults"] if isinstance(v, dict)]
    if isinstance(parsed, list):
        return [v for v in parsed if isinstance(v, dict)]
    return []


def _extract_item_list(parsed: Any) -> list[dict[str, Any]]:
    if isinstance(parsed, list):
        return [it for it in parsed if isinstance(it, dict)]
    if isinstance(parsed, dict) and isinstance(parsed.get("items"), list):
        return [it for it in parsed["items"] if isinstance(it, dict)]
    return []


def _extract_item_type(item: dict[str, Any]) -> str:
    content = item.get("content")
    if isinstance(content, dict):
        inner = content.get("content")
        if isinstance(inner, dict) and inner:
            first_key = next(iter(inner.keys()))
            return str(first_key).lower()
    raw_type = item.get("type") or item.get("item_type") or ""
    return str(raw_type).lower() or "unknown"


def _extract_safe_item_metadata(item: dict[str, Any], default_vault: str = "") -> dict[str, Any]:
    """Extract allowlisted non-secret metadata from a ``pass-cli item list`` entry.

    NEVER returns passwords, hidden fields, notes, TOTP seeds, or secret values.
    """
    obj = item.get("item") if isinstance(item.get("item"), dict) else item
    content = obj.get("content") if isinstance(obj.get("content"), dict) else {}

    title = ""
    if isinstance(content.get("title"), str) and content["title"].strip():
        title = content["title"].strip()
    elif isinstance(obj.get("title"), str) and obj["title"].strip():
        title = obj["title"].strip()
    elif isinstance(obj.get("name"), str) and obj["name"].strip():
        title = obj["name"].strip()

    item_id = str(obj.get("item_id") or obj.get("id") or "").strip()
    share_id = str(obj.get("share_id") or "").strip()
    state = str(obj.get("state") or "active").strip()
    vault_name = str(obj.get("vault_name") or obj.get("vault") or default_vault).strip()

    # Collect non-secret URLs and field NAMES only (never field values!).
    urls: list[str] = []
    username = ""
    field_names: list[str] = []

    inner = content.get("content") if isinstance(content.get("content"), dict) else {}
    login = inner.get("Login") or inner.get("login")
    if isinstance(login, dict):
        raw_user = login.get("item_username") or login.get("username") or login.get("email")
        if isinstance(raw_user, str) and raw_user.strip():
            username = raw_user.strip()
        raw_urls = login.get("urls")
        if isinstance(raw_urls, list):
            urls = [str(u).strip() for u in raw_urls if str(u).strip()]

    extra_fields = content.get("extra_fields") or obj.get("extra_fields") or []
    if isinstance(extra_fields, list):
        for ef in extra_fields:
            if isinstance(ef, dict):
                fname = str(ef.get("name") or ef.get("title") or "").strip()
                if fname and fname not in field_names:
                    field_names.append(fname)

    out: dict[str, Any] = {
        "item_id": item_id,
        "share_id": share_id,
        "vault": vault_name,
        "title": title,
        "type": _extract_item_type(obj),
        "state": state,
    }
    if username:
        out["username"] = username
    if urls:
        out["urls"] = urls
    if field_names:
        out["field_names"] = field_names
    for ts_key in ("create_time", "modify_time", "created_at", "updated_at"):
        if obj.get(ts_key) is not None:
            out[ts_key] = obj[ts_key]
    return out


def _extract_field_value_from_entry(entry: Any) -> str | None:
    if not isinstance(entry, dict):
        return None
    if isinstance(entry.get("value"), str):
        return entry["value"]
    content = entry.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        for variant in ("Hidden", "hidden", "Text", "text", "Totp", "totp", "Value", "value"):
            val = content.get(variant)
            if isinstance(val, str):
                return val
            if isinstance(val, dict):
                inner = val.get("content") or val.get("value")
                if isinstance(inner, str):
                    return inner
    return None


def _extract_single_field_from_view(stdout: str, requested_field: str) -> str | None:
    """Extract ONLY the single requested field value from ``pass-cli item view`` output."""
    text = (stdout or "").strip()
    if not text:
        return None

    parsed = _parse_json_lenient(text)
    if isinstance(parsed, str):
        return parsed
    if parsed is None:
        # Plain single-field stdout (e.g. human format for --field)
        return text

    if not isinstance(parsed, dict):
        return None

    # Direct single-field JSON wrappers
    if isinstance(parsed.get("value"), str):
        return parsed["value"]
    want = requested_field.strip().casefold()
    for k, v in parsed.items():
        if k.casefold() == want and isinstance(v, str):
            return v

    # Nested full-item JSON fallback (extract ONLY requested field)
    obj = parsed.get("item") if isinstance(parsed.get("item"), dict) else parsed
    content = obj.get("content") if isinstance(obj.get("content"), dict) else {}

    # Check Login fields (password/username/email/totp_uri)
    inner = content.get("content") if isinstance(content.get("content"), dict) else {}
    login = inner.get("Login") or inner.get("login")
    if isinstance(login, dict):
        login_aliases = {
            "password": login.get("password"),
            "username": login.get("item_username") or login.get("username"),
            "email": login.get("item_email") or login.get("email"),
            "totp": login.get("totp_uri"),
            "totp_uri": login.get("totp_uri"),
        }
        val = login_aliases.get(want)
        if isinstance(val, str):
            return val

    if want == "note":
        note = content.get("note") if isinstance(content.get("note"), str) else obj.get("note")
        if isinstance(note, str):
            return note

    # Search extra_fields and custom sections
    field_lists: list[Any] = [
        content.get("extra_fields"),
        obj.get("extra_fields"),
        content.get("fields"),
        obj.get("fields"),
    ]
    custom = inner.get("Custom") or inner.get("custom")
    if isinstance(custom, dict):
        for sec in custom.get("sections") or []:
            if isinstance(sec, dict):
                field_lists.append(sec.get("section_fields") or sec.get("fields"))
    for container in (content, obj):
        for sec in container.get("sections") or []:
            if isinstance(sec, dict):
                field_lists.append(sec.get("section_fields") or sec.get("fields"))

    for flist in field_lists:
        if not isinstance(flist, list):
            continue
        for entry in flist:
            if not isinstance(entry, dict):
                continue
            fname = str(
                entry.get("name")
                or entry.get("title")
                or entry.get("field_name")
                or ""
            ).strip()
            if fname.casefold() == want:
                extracted = _extract_field_value_from_entry(entry)
                if extracted is not None:
                    return extracted
    return None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _find_repo_tool(relative_path: str) -> Path | None:
    """Locate an AitherOS escrow verifier script without hardcoding a single checkout."""
    candidates: list[Path] = []
    env_root = os.environ.get("AITHER_REPO_ROOT", "").strip()
    if env_root:
        candidates.append(Path(env_root).expanduser() / relative_path)

    here = Path(__file__).resolve()
    for parent in here.parents:
        candidates.append(parent / relative_path)

    candidates.append(Path.cwd() / relative_path)
    candidates.append(Path.home() / "dev" / "AitherOS" / relative_path)

    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _sanitize_audit_entry(entry: Any) -> dict[str, Any]:
    """Return a non-secret representation of a ``pass-cli agent monitor`` entry."""
    if not isinstance(entry, dict):
        return {"raw": str(entry)[:200]}
    clean: dict[str, Any] = {}
    for k, v in entry.items():
        if str(k).strip().casefold() in _SENSITIVE_FIELD_KEYS:
            continue
        if isinstance(v, (str, int, float, bool)) or v is None:
            clean[str(k)] = v
        elif isinstance(v, dict):
            clean[str(k)] = {
                str(sk): sv
                for sk, sv in v.items()
                if str(sk).strip().casefold() not in _SENSITIVE_FIELD_KEYS
                and isinstance(sv, (str, int, float, bool, type(None)))
            }
        elif isinstance(v, list):
            clean[str(k)] = [str(x)[:120] for x in v[:20]]
    return clean


# ── Public Model-Facing Tools (9) ────────────────────────────────────────────────


def proton_pass_status() -> str:
    """Return non-secret Proton Pass CLI, session, vault, and agent PAT expiry health.

    Use to verify ``pass-cli`` installation, active session identity, available vaults,
    separation-of-duties posture (``AitherSecrets-Mirror`` vs ``Aither-Breakglass``),
    and agent PAT expiry days remaining. Never returns secret values or PAT tokens.
    """
    cli_bin = _find_pass_cli()
    mirror_vault = _mirror_vault_name()
    breakglass_vault = _breakglass_vault_name()
    sod_ok = bool(
        mirror_vault
        and breakglass_vault
        and mirror_vault.casefold() != breakglass_vault.casefold()
    )

    if not cli_bin:
        return _json_out({
            "ok": False,
            "installed": False,
            "error": "pass-cli binary not found in PATH or ~/.local/bin/pass-cli",
            "install_hint": "Install official pass-cli from https://developer.proton.me/pass-cli",
            "separation_of_duties": {
                "mirror_vault": mirror_vault,
                "breakglass_vault": breakglass_vault,
                "ok": sod_ok,
            },
        })

    env = _build_pass_env()
    version = ""
    try:
        vproc = _run_subprocess([cli_bin, "--version"], env=env, timeout=15.0)
        raw_ver = (vproc.stdout or vproc.stderr or "").strip()
        version = raw_ver.splitlines()[0] if raw_ver else ""
    except (OSError, subprocess.TimeoutExpired):
        version = ""

    # 1. Session status
    session_active = False
    session_info: dict[str, Any] = {}
    session_error = ""
    try:
        iproc = _run_subprocess([cli_bin, "info", "--output", "json"], env=env, timeout=20.0)
        if iproc.returncode == 0:
            session_active = True
            parsed = _parse_json_lenient(iproc.stdout)
            if isinstance(parsed, dict):
                safe_session_keys = (
                    "username",
                    "email",
                    "release_track",
                    "session_has_lock",
                    "account_type",
                )
                for safe_k in safe_session_keys:
                    if safe_k in parsed:
                        session_info[safe_k] = parsed[safe_k]
        else:
            session_error = _sanitize_error(iproc.stderr or iproc.stdout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        session_error = f"{type(exc).__name__}: {exc}"

    # 2. Vault list (non-secret names + SoD roles)
    vaults: list[dict[str, Any]] = []
    if session_active:
        try:
            vlist_proc = _run_subprocess(
                [cli_bin, "vault", "list", "--output", "json"],
                env=env,
                timeout=25.0,
            )
            if vlist_proc.returncode == 0:
                raw_vaults = _extract_vault_list(_parse_json_lenient(vlist_proc.stdout))
                bg_names = _forbidden_breakglass_names()
                for v in raw_vaults:
                    vname = str(v.get("name") or "").strip()
                    vaults.append({
                        "name": vname,
                        "is_mirror": vname.casefold() == mirror_vault.casefold(),
                        "is_breakglass": vname.casefold() in bg_names,
                    })
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.debug("pass-cli vault list failed during status check: %s", exc)

    # 3. Agent PAT health + expiry days remaining (NEVER expose pat_id/token)
    agents: list[dict[str, Any]] = []
    agents_note = ""
    if session_active:
        try:
            aproc = _run_subprocess(
                [cli_bin, "agent", "list", "--output", "json"],
                env=env,
                timeout=25.0,
            )
            if aproc.returncode == 0:
                raw_agents = _parse_json_lenient(aproc.stdout)
                if isinstance(raw_agents, dict):
                    raw_agents = raw_agents.get("agents") or raw_agents.get("items") or []
                if isinstance(raw_agents, list):
                    now = time.time()
                    for entry in raw_agents:
                        if not isinstance(entry, dict):
                            continue
                        aname = str(entry.get("name") or "").strip()
                        exp_raw = entry.get("expire_time") or entry.get("expires_at")
                        days_rem: float | None = None
                        expires_at = ""
                        exp_status = "unknown"
                        if isinstance(exp_raw, (int, float)) and exp_raw > 0:
                            days_rem = round((float(exp_raw) - now) / 86400.0, 1)
                            expires_at = datetime.fromtimestamp(
                                float(exp_raw),
                                tz=timezone.utc,  # noqa: UP017
                            ).strftime("%Y-%m-%dT%H:%M:%SZ")
                            if days_rem <= 0:
                                exp_status = "expired"
                            elif days_rem <= PAT_EXPIRY_WARN_DAYS:
                                exp_status = "expiring_soon"
                            else:
                                exp_status = "healthy"
                        agents.append({
                            "name": aname,
                            "expires_at": expires_at,
                            "days_remaining": days_rem,
                            "status": exp_status,
                        })
            else:
                agents_note = (
                    _sanitize_error(aproc.stderr or aproc.stdout)
                    or "agent list unavailable for current session type"
                )
        except (OSError, subprocess.TimeoutExpired) as exc:
            agents_note = f"agent list check failed: {type(exc).__name__}"

    result: dict[str, Any] = {
        "ok": session_active and sod_ok,
        "installed": True,
        "binary": cli_bin,
        "version": version,
        "session_active": session_active,
        "session": session_info,
        "vault_count": len(vaults),
        "vaults": vaults,
        "agent_count": len(agents),
        "agents": agents,
        "separation_of_duties": {
            "mirror_vault": mirror_vault,
            "breakglass_vault": breakglass_vault,
            "ok": sod_ok,
        },
    }
    if session_error:
        result["error"] = session_error
    if agents_note:
        result["agents_note"] = agents_note
    return _json_out(result)


def proton_pass_list(vault: str = "") -> str:
    """List Proton Pass vaults or safe item metadata inside one vault.

    When ``vault`` is empty, returns the list of accessible vaults. When ``vault``
    is provided, returns allowlisted item metadata (title, item_id, type, state,
    username, URLs, field names) ONLY — NEVER passes ``--show-secrets`` and NEVER
    returns passwords, hidden fields, TOTP seeds, or notes.
    """
    cli_bin = _find_pass_cli()
    if not cli_bin:
        return _json_out({
            "ok": False,
            "error": "pass-cli binary not found in PATH or ~/.local/bin/pass-cli",
        })

    env = _build_pass_env()
    target_vault = (vault or "").strip()

    if not target_vault:
        try:
            proc = _run_subprocess(
                [cli_bin, "vault", "list", "--output", "json"],
                env=env,
                timeout=25.0,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return _json_out({
                "ok": False,
                "error": f"pass-cli vault list failed: {type(exc).__name__}",
            })
        if proc.returncode != 0:
            err_msg = (
                _sanitize_error(proc.stderr or proc.stdout)
                or f"pass-cli vault list exited {proc.returncode}"
            )
            return _json_out({"ok": False, "error": err_msg})
        raw_vaults = _extract_vault_list(_parse_json_lenient(proc.stdout))
        bg_names = _forbidden_breakglass_names()
        mirror_cf = _mirror_vault_name().casefold()
        vaults_out = [
            {
                "name": str(v.get("name") or "").strip(),
                "share_id": str(v.get("share_id") or "").strip(),
                "is_mirror": str(v.get("name") or "").strip().casefold() == mirror_cf,
                "is_breakglass": str(v.get("name") or "").strip().casefold() in bg_names,
            }
            for v in raw_vaults
        ]
        return _json_out({
            "ok": True,
            "mode": "vaults",
            "count": len(vaults_out),
            "vaults": vaults_out,
        })

    # NEVER pass --show-secrets!
    cmd = [
        cli_bin,
        "item",
        "list",
        "--vault-name",
        target_vault,
        "--output",
        "json",
    ]
    try:
        proc = _run_subprocess(cmd, env=env, timeout=30.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _json_out({
            "ok": False,
            "vault": target_vault,
            "error": f"pass-cli item list failed: {type(exc).__name__}",
        })

    if proc.returncode != 0:
        err_msg = (
            _sanitize_error(proc.stderr or proc.stdout)
            or f"pass-cli item list exited {proc.returncode}"
        )
        return _json_out({"ok": False, "vault": target_vault, "error": err_msg})

    raw_items = _extract_item_list(_parse_json_lenient(proc.stdout))
    safe_items = [_extract_safe_item_metadata(it, default_vault=target_vault) for it in raw_items]
    out: dict[str, Any] = {
        "ok": True,
        "mode": "items",
        "vault": target_vault,
        "count": len(safe_items),
        "items": safe_items,
    }
    if target_vault.casefold() in _forbidden_breakglass_names():
        out["warning"] = (
            "break-glass vault: metadata listing only; automated secret reads via "
            "proton_pass_get_secret are hard-refused"
        )
    return _json_out(out)


def proton_pass_get_secret(uri: str, reason: str) -> str:
    """Fetch a single field from Proton Pass using ``pass://<vault>/<item>/<field>``.

    Enforces two mandatory security controls:
      1. ``reason`` MUST be a non-empty string (<= 300 chars), forwarded exclusively
         via ``PROTON_PASS_AGENT_REASON`` env (never argv) for E2EE audit logs.
      2. Hard-refuses ``Aither-Breakglass`` (and ``PROTON_PASS_BREAKGLASS_VAULT``),
         including share-ID aliases, to uphold strict separation of duties.
    """
    clean_reason, reason_err = _validate_reason(reason)
    if reason_err or clean_reason is None:
        return _json_out({"ok": False, "policy_denied": True, "error": reason_err})

    parsed_uri, uri_err = _parse_pass_uri(uri)
    if uri_err or parsed_uri is None:
        return _json_out({"ok": False, "error": uri_err})

    vault_part, item_part, field_part = parsed_uri
    forbidden = _forbidden_breakglass_names()
    if vault_part.casefold() in forbidden:
        return _json_out({
            "ok": False,
            "policy_denied": True,
            "vault": vault_part,
            "error": (
                f"Refused automated secret read from break-glass vault '{vault_part}': "
                "human-only break-glass vaults (Aither-Breakglass / PROTON_PASS_BREAKGLASS_VAULT) "
                "are strictly isolated from agent secret reads."
            ),
        })

    cli_bin = _find_pass_cli()
    if not cli_bin:
        return _json_out({
            "ok": False,
            "error": "pass-cli binary not found in PATH or ~/.local/bin/pass-cli",
        })

    env = _build_pass_env(reason=clean_reason)

    # Defense-in-depth: if caller passed an opaque share_id/vault_id instead of a
    # human vault name, verify it does not resolve to a break-glass vault.
    use_share_id = False
    if _looks_like_opaque_id(vault_part):
        try:
            vproc = _run_subprocess(
                [cli_bin, "vault", "list", "--output", "json"],
                env=env,
                timeout=20.0,
            )
            if vproc.returncode == 0:
                for v in _extract_vault_list(_parse_json_lenient(vproc.stdout)):
                    vname = str(v.get("name") or "").strip()
                    sid = str(v.get("share_id") or "").strip()
                    vid = str(v.get("vault_id") or "").strip()
                    if vault_part in (sid, vid):
                        if vname.casefold() in forbidden:
                            return _json_out({
                                "ok": False,
                                "policy_denied": True,
                                "vault": vname,
                                "error": (
                                    "Refused automated secret read from break-glass "
                                    f"vault '{vname}' (matched by share/vault ID)."
                                ),
                            })
                        if vault_part == sid:
                            use_share_id = True
                        break
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.debug("pass-cli vault list share_id check failed: %s", exc)

    cmd = [cli_bin, "item", "view"]
    if use_share_id:
        cmd.extend(["--share-id", vault_part])
    else:
        cmd.extend(["--vault-name", vault_part])

    if _looks_like_opaque_id(item_part):
        cmd.extend(["--item-id", item_part])
    else:
        cmd.extend(["--item-title", item_part])

    cmd.extend(["--field", field_part, "--output", "json"])

    try:
        proc = _run_subprocess(cmd, env=env, timeout=30.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _json_out({
            "ok": False,
            "vault": vault_part,
            "item": item_part,
            "field": field_part,
            "error": f"pass-cli item view failed: {type(exc).__name__}",
        })

    if proc.returncode != 0:
        err_msg = (
            _sanitize_error(proc.stderr or proc.stdout)
            or f"pass-cli item view exited {proc.returncode}"
        )
        return _json_out({
            "ok": False,
            "vault": vault_part,
            "item": item_part,
            "field": field_part,
            "error": err_msg,
        })

    value = _extract_single_field_from_view(proc.stdout, field_part)
    if value is None:
        return _json_out({
            "ok": False,
            "vault": vault_part,
            "item": item_part,
            "field": field_part,
            "error": (
                f"field '{field_part}' not found on item '{item_part}' "
                f"in vault '{vault_part}'"
            ),
        })

    digest_prefix = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    return _json_out({
        "ok": True,
        "vault": vault_part,
        "item": item_part,
        "field": field_part,
        "reason": clean_reason,
        "value": value,
        "sha256_prefix": digest_prefix,
    })


def proton_pass_mirror_sync(dry_run: bool = True, target: str = "proton_pass") -> str:
    """Run declarative AitherSecrets mirror sync via ``adk.sync.targets.sync_targets``.

    Defaults to ``dry_run=True`` and ``target="proton_pass"`` for safe previews.
    Returns redacted audit summary JSON ONLY — NEVER secret values.
    """
    try:
        from adk.sync.targets import sync_targets  # type: ignore[import-not-found]
    except ImportError as exc:
        return _json_out({
            "ok": False,
            "dry_run": bool(dry_run),
            "target": target,
            "error": f"adk.sync.targets unavailable: {exc}",
        })

    target_filter = (target or "proton_pass").strip() or "proton_pass"
    try:
        outcomes = sync_targets(
            dry_run=bool(dry_run),
            target_filter=target_filter,
        )
    except Exception as exc:  # noqa: BLE001 -- fail soft with sanitized message
        return _json_out({
            "ok": False,
            "dry_run": bool(dry_run),
            "target": target_filter,
            "error": f"{type(exc).__name__}: {_sanitize_error(str(exc))}",
        })

    redacted_outcomes: list[dict[str, Any]] = []
    counts = {"synced": 0, "dry_run_ok": 0, "failed": 0, "skipped": 0}
    for outcome in outcomes or []:
        if hasattr(outcome, "to_dict"):
            raw_dict = outcome.to_dict()
        elif isinstance(outcome, dict):
            raw_dict = dict(outcome)
        else:
            raw_dict = {}
        safe_row = {
            k: raw_dict.get(k, "")
            for k in _OUTCOME_ALLOWED_KEYS
            if k in raw_dict
        }
        redacted_outcomes.append(safe_row)
        st = str(safe_row.get("status") or "").upper()
        if st == "SYNCED":
            counts["synced"] += 1
        elif st == "DRY_RUN_OK":
            counts["dry_run_ok"] += 1
        elif st == "FAILED":
            counts["failed"] += 1
        elif st == "SKIPPED":
            counts["skipped"] += 1

    return _json_out({
        "ok": counts["failed"] == 0,
        "dry_run": bool(dry_run),
        "target": target_filter,
        "total": len(redacted_outcomes),
        "counts": counts,
        "outcomes": redacted_outcomes,
    })


def proton_pass_agent_audit(agent_name: str = DEFAULT_AGENT_NAME) -> str:
    """Return ``pass-cli agent monitor`` E2EE audit summary for a Proton Pass AI agent.

    Inspects audited reads/writes performed by ``agent_name`` (default:
    ``aither-secrets-mirror``). Returns non-secret summary counts and sanitized
    audit entries.
    """
    cli_bin = _find_pass_cli()
    if not cli_bin:
        return _json_out({
            "ok": False,
            "agent_name": agent_name,
            "error": "pass-cli binary not found in PATH or ~/.local/bin/pass-cli",
        })

    clean_agent = (agent_name or "").strip()
    cmd = [cli_bin, "agent", "monitor"]
    if clean_agent:
        cmd.append(clean_agent)
    cmd.extend(["--output", "json"])

    env = _build_pass_env()
    try:
        proc = _run_subprocess(cmd, env=env, timeout=30.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _json_out({
            "ok": False,
            "agent_name": clean_agent,
            "error": f"pass-cli agent monitor failed: {type(exc).__name__}",
        })

    if proc.returncode != 0:
        err_msg = (
            _sanitize_error(proc.stderr or proc.stdout)
            or f"pass-cli agent monitor exited {proc.returncode}"
        )
        return _json_out({
            "ok": False,
            "agent_name": clean_agent,
            "error": err_msg,
        })

    parsed = _parse_json_lenient(proc.stdout)
    raw_entries: list[Any]
    if isinstance(parsed, list):
        raw_entries = parsed
    elif isinstance(parsed, dict):
        raw_entries = (
            parsed.get("entries")
            or parsed.get("records")
            or parsed.get("events")
            or parsed.get("items")
            or []
        )
        if not isinstance(raw_entries, list):
            raw_entries = []
    else:
        raw_entries = []

    entries = [_sanitize_audit_entry(e) for e in raw_entries]
    actions_breakdown: dict[str, int] = {}
    latest_ts: Any = None
    for entry in entries:
        action = str(
            entry.get("action")
            or entry.get("event")
            or entry.get("command")
            or entry.get("type")
            or "unknown"
        )
        actions_breakdown[action] = actions_breakdown.get(action, 0) + 1
        ts = (
            entry.get("timestamp")
            or entry.get("time")
            or entry.get("create_time")
            or entry.get("created_at")
        )
        if ts is not None and (latest_ts is None or str(ts) > str(latest_ts)):
            latest_ts = ts

    return _json_out({
        "ok": True,
        "agent_name": clean_agent or "(current-agent)",
        "entry_count": len(entries),
        "actions_breakdown": actions_breakdown,
        "latest_timestamp": latest_ts,
        "entries": entries[:50],
    })


def proton_drive_list(path: str = DEFAULT_DRIVE_PATH) -> str:
    """List files and folders in Proton Drive via native ``proton-drive filesystem list``.

    Defaults ``PROTON_DRIVE_CREDENTIALS_STORE=pass`` when unset in the environment
    for headless Linux compatibility.
    """
    norm_path, path_err = _normalize_drive_path(path, default=DEFAULT_DRIVE_PATH)
    if path_err or norm_path is None:
        return _json_out({"ok": False, "error": path_err})

    drive_bin = _find_proton_drive()
    if not drive_bin:
        return _json_out({
            "ok": False,
            "path": norm_path,
            "error": "proton-drive binary not found in PATH or ~/.local/bin/proton-drive",
        })

    env = _build_drive_env()
    cred_store = env.get("PROTON_DRIVE_CREDENTIALS_STORE", "")
    cmd = [drive_bin, "filesystem", "list", norm_path, "--json"]

    try:
        proc = _run_subprocess(cmd, env=env, timeout=60.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _json_out({
            "ok": False,
            "path": norm_path,
            "credentials_store": cred_store,
            "error": f"proton-drive list failed: {type(exc).__name__}",
        })

    parsed = _parse_json_lenient(proc.stdout)
    if proc.returncode != 0:
        err_msg = (
            _sanitize_error(proc.stderr or proc.stdout)
            or f"proton-drive list exited {proc.returncode}"
        )
        return _json_out({
            "ok": False,
            "path": norm_path,
            "credentials_store": cred_store,
            "error": err_msg,
        })

    raw_nodes: list[Any]
    if isinstance(parsed, list):
        raw_nodes = parsed
    elif isinstance(parsed, dict):
        raw_nodes = parsed.get("items") or parsed.get("nodes") or parsed.get("entries") or []
        if not isinstance(raw_nodes, list):
            raw_nodes = []
    else:
        raw_nodes = []

    entries: list[dict[str, Any]] = []
    for node in raw_nodes:
        if not isinstance(node, dict):
            continue
        raw_name = node.get("name")
        if isinstance(raw_name, dict):
            name_val = str(raw_name.get("value") or "").strip()
        else:
            name_val = str(raw_name or "").strip()
        size_bytes = (
            node.get("totalStorageSize")
            if node.get("totalStorageSize") is not None
            else node.get("size")
        )
        entries.append({
            "name": name_val,
            "type": str(node.get("type") or "unknown"),
            "size_bytes": size_bytes,
            "media_type": node.get("mediaType") or "",
            "created_at": node.get("creationTime") or "",
            "modified_at": node.get("modificationTime") or "",
            "is_shared": bool(node.get("isShared", False)),
            "uid": str(node.get("uid") or ""),
        })

    return _json_out({
        "ok": True,
        "path": norm_path,
        "credentials_store": cred_store,
        "count": len(entries),
        "entries": entries,
    })


def proton_drive_upload(
    local_path: str,
    remote_dir: str = DEFAULT_ESCROW_DIR,
) -> str:
    """Upload a local file or folder to Proton Drive preserving revision history.

    Uses native ``proton-drive filesystem upload`` with
    ``--folder-conflict-strategy merge --file-conflict-strategy create-new-revision --json``
    and defaults ``PROTON_DRIVE_CREDENTIALS_STORE=pass`` when unset.
    """
    raw_local = (local_path or "").strip()
    if not raw_local:
        return _json_out({"ok": False, "error": "local_path is required"})

    src = Path(raw_local).expanduser()
    if not src.exists():
        return _json_out({
            "ok": False,
            "local_path": str(src),
            "error": f"local_path does not exist: {src}",
        })

    norm_remote, remote_err = _normalize_drive_path(remote_dir, default=DEFAULT_ESCROW_DIR)
    if remote_err or norm_remote is None:
        return _json_out({"ok": False, "local_path": str(src), "error": remote_err})

    drive_bin = _find_proton_drive()
    if not drive_bin:
        return _json_out({
            "ok": False,
            "local_path": str(src),
            "remote_dir": norm_remote,
            "error": "proton-drive binary not found in PATH or ~/.local/bin/proton-drive",
        })

    file_sha256 = ""
    if src.is_file():
        try:
            file_sha256 = _sha256_file(src)
        except OSError as exc:
            return _json_out({
                "ok": False,
                "local_path": str(src),
                "remote_dir": norm_remote,
                "error": f"unable to read local_path: {exc}",
            })

    env = _build_drive_env()
    cred_store = env.get("PROTON_DRIVE_CREDENTIALS_STORE", "")
    cmd = [
        drive_bin,
        "filesystem",
        "upload",
        "--folder-conflict-strategy",
        "merge",
        "--file-conflict-strategy",
        "create-new-revision",
        str(src),
        norm_remote,
        "--json",
    ]

    try:
        proc = _run_subprocess(cmd, env=env, timeout=180.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _json_out({
            "ok": False,
            "local_path": str(src),
            "remote_dir": norm_remote,
            "credentials_store": cred_store,
            "error": f"proton-drive upload failed: {type(exc).__name__}",
        })

    parsed = _parse_json_lenient(proc.stdout)
    failed_items = 0
    if isinstance(parsed, dict) and parsed.get("failedItems") is not None:
        try:
            failed_items = int(parsed["failedItems"])
        except (TypeError, ValueError):
            failed_items = 0

    if proc.returncode != 0 or failed_items > 0:
        err_msg = (
            _sanitize_error(proc.stderr or proc.stdout)
            or f"proton-drive upload exited {proc.returncode}"
        )
        return _json_out({
            "ok": False,
            "local_path": str(src),
            "remote_dir": norm_remote,
            "credentials_store": cred_store,
            "failed_items": failed_items,
            "error": err_msg,
        })

    return _json_out({
        "ok": True,
        "local_path": str(src),
        "filename": src.name,
        "remote_dir": norm_remote,
        "credentials_store": cred_store,
        "sha256": file_sha256,
        "conflict_strategy": {
            "folder": "merge",
            "file": "create-new-revision",
        },
        "result": parsed if isinstance(parsed, (dict, list)) else {},
    })


def proton_escrow_status(include_signing_keys: bool = True) -> str:
    """Run live non-destructive ``RKE004`` and ``SK004`` third-jurisdiction escrow checks.

    Verifies:
      - ``RKE004``: Proton Drive ``/my-files/AitherEscrow/root-keys.enc`` matches
        the encrypted backup repository copy byte-for-byte (SHA-256 only).
      - ``SK004`` (when ``include_signing_keys=True``): local Ed25519 signing keys
        restore byte-identical from ``Aither-Breakglass`` (SHA-256 only).

    Fail-closed contract: exit ``0`` = OK, ``1`` = VIOLATION, ``2`` = DEAD.
    Zero key material or secret values are ever emitted.
    """
    mirror_vault = _mirror_vault_name()
    breakglass_vault = _breakglass_vault_name()
    sod_ok = bool(
        mirror_vault
        and breakglass_vault
        and mirror_vault.casefold() != breakglass_vault.casefold()
    )

    env = _build_drive_env()
    env["PROTON_PASS_DISABLE_TELEMETRY"] = "1"
    env["PROTON_PASS_NO_UPDATE_CHECK"] = "1"
    if not env.get("PROTON_PASS_AGENT_REASON", "").strip():
        env["PROTON_PASS_AGENT_REASON"] = "proton-dev escrow status SHA-256 verification"

    status_map = {0: "OK", 1: "VIOLATION", 2: "DEAD"}

    def _run_gate(rel_script: str, label: str) -> dict[str, Any]:
        script = _find_repo_tool(rel_script)
        if script is None:
            return {
                "exit_code": 2,
                "status": "DEAD",
                "summary": f"{label} verifier script not found: {rel_script}",
            }
        try:
            proc = _run_subprocess(
                [sys.executable, str(script), "--proton-only"],
                env=env,
                timeout=120.0,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "exit_code": 2,
                "status": "DEAD",
                "summary": f"{label} execution failed: {type(exc).__name__}",
            }
        rc = proc.returncode if proc.returncode in (0, 1, 2) else 2
        combined = "\n".join(
            ln.strip()
            for ln in f"{proc.stdout or ''}\n{proc.stderr or ''}".splitlines()
            if ln.strip()
        )
        lines = combined.splitlines()
        summary = lines[-1][:240] if lines else f"{label} exited {rc}"
        return {
            "exit_code": rc,
            "status": status_map.get(rc, "DEAD"),
            "summary": summary,
            "script": str(script),
        }

    rke004 = _run_gate("AitherOS/dev/tools/check_root_keys_escrowed.py", "RKE004")
    if include_signing_keys:
        sk004 = _run_gate("AitherOS/dev/tools/check_signing_keys_recoverable.py", "SK004")
    else:
        sk004 = {"skipped": True, "status": "SKIPPED", "exit_code": 0}

    worst_rc = rke004["exit_code"]
    if include_signing_keys:
        worst_rc = max(worst_rc, sk004["exit_code"])
    if not sod_ok:
        worst_rc = max(worst_rc, 2)

    return _json_out({
        "ok": worst_rc == 0,
        "status": status_map.get(worst_rc, "DEAD"),
        "credentials_store": env.get("PROTON_DRIVE_CREDENTIALS_STORE", ""),
        "separation_of_duties": {
            "mirror_vault": mirror_vault,
            "breakglass_vault": breakglass_vault,
            "ok": sod_ok,
        },
        "rke004": rke004,
        "sk004": sk004,
    })


def proton_lumo_chat(
    prompt: str,
    model: str = DEFAULT_LUMO_MODEL,
    system: str = "",
) -> str:
    """Call Proton Lumo API (Swiss/EU zero-training privacy-tier cloud chat).

    Uses ``https://lumo-api.proton.me/v1/chat/completions`` authenticated via
    ``Bearer $LUMO_API_KEY``. Fails soft with actionable setup guidance when
    ``LUMO_API_KEY`` is unset.
    """
    endpoint = os.environ.get("PROTON_LUMO_API_URL", "").strip() or DEFAULT_LUMO_URL
    api_key = os.environ.get("LUMO_API_KEY", "").strip()

    if not api_key:
        return _json_out({
            "ok": False,
            "configured": False,
            "endpoint": endpoint,
            "model": (model or DEFAULT_LUMO_MODEL).strip() or DEFAULT_LUMO_MODEL,
            "error": "LUMO_API_KEY is not set in the environment",
            "guidance": (
                "Create a Proton Lumo API key at https://developer.proton.me/lumo-api "
                "and set LUMO_API_KEY in your environment (or fetch it from AitherSecrets / "
                "Proton Pass) before calling proton_lumo_chat."
            ),
            "privacy_tier": {
                "provider": "proton_lumo",
                "jurisdiction": "CH/EU",
                "zero_training": True,
            },
        })

    clean_prompt = (prompt or "").strip()
    if not clean_prompt:
        return _json_out({
            "ok": False,
            "configured": True,
            "error": "prompt must be non-empty",
        })

    model_name = (model or DEFAULT_LUMO_MODEL).strip() or DEFAULT_LUMO_MODEL
    messages: list[dict[str, str]] = []
    if system and system.strip():
        messages.append({"role": "system", "content": system.strip()})
    messages.append({"role": "user", "content": clean_prompt})

    body = json.dumps({
        "model": model_name,
        "messages": messages,
    }).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "aither-proton-dev/0.1.0",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=60.0) as resp:
            raw_resp = resp.read().decode("utf-8", errors="replace")
            status_code = getattr(resp, "status", 200)
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
        except (OSError, AttributeError, ValueError):
            err_body = str(exc)
        return _json_out({
            "ok": False,
            "configured": True,
            "endpoint": endpoint,
            "model": model_name,
            "http_status": exc.code,
            "error": _sanitize_error(err_body, redact=(api_key,)) or f"HTTP {exc.code}",
        })
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return _json_out({
            "ok": False,
            "configured": True,
            "endpoint": endpoint,
            "model": model_name,
            "error": _sanitize_error(f"{type(exc).__name__}: {exc}", redact=(api_key,)),
        })

    parsed = _parse_json_lenient(raw_resp)
    if not isinstance(parsed, dict):
        return _json_out({
            "ok": False,
            "configured": True,
            "endpoint": endpoint,
            "model": model_name,
            "http_status": status_code,
            "error": "Lumo API returned non-JSON response",
        })

    reply = ""
    finish_reason = ""
    choices = parsed.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0] if isinstance(choices[0], dict) else {}
        msg = first.get("message") if isinstance(first.get("message"), dict) else {}
        reply = str(msg.get("content") or "")
        finish_reason = str(first.get("finish_reason") or "")

    return _json_out({
        "ok": True,
        "configured": True,
        "endpoint": endpoint,
        "model": str(parsed.get("model") or model_name),
        "id": str(parsed.get("id") or ""),
        "reply": reply,
        "finish_reason": finish_reason,
        "usage": parsed.get("usage") if isinstance(parsed.get("usage"), dict) else {},
        "privacy_tier": {
            "provider": "proton_lumo",
            "jurisdiction": "CH/EU",
            "zero_training": True,
        },
    })


__all__ = [
    "proton_drive_list",
    "proton_drive_upload",
    "proton_escrow_status",
    "proton_lumo_chat",
    "proton_pass_agent_audit",
    "proton_pass_get_secret",
    "proton_pass_list",
    "proton_pass_mirror_sync",
    "proton_pass_status",
]
