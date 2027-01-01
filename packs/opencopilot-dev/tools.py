"""Agent tools for the OpenCopilot Dev Env Pack (`awpack/packs/opencopilot-dev`)."""

from __future__ import annotations

import json
import logging
import os
import shutil
import ssl
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)
USER_AGENT = "awpack-opencopilot-dev/0.1.0"

BUILTIN_PRESETS: dict[str, dict[str, Any]] = {
    "byok-starter": {
        "id": "byok-starter",
        "label": "BYOK Starter (Zero GPU)",
        "require_local_gpu": False,
        "allow_cloud_egress": True,
        "platform_max_task_usd": 0.0,
        "tier1_provider": "byok",
        "description": (
            "Bring your own frontier API key (Anthropic, OpenAI, Gemini, DeepSeek, "
            "or OpenRouter) with AitherOS harness, awpack tools, and awwall egress guard."
        ),
    },
    "sovereign": {
        "id": "sovereign",
        "label": "Sovereign Local ($0/task)",
        "require_local_gpu": True,
        "allow_cloud_egress": False,
        "platform_max_task_usd": 0.0,
        "tier1_provider": "local-awzeal",
        "description": (
            "100% local sovereign AitherZeal-35B / Bonsai-2.5-27B fleet, zero cloud egress."
        ),
    },
    "balanced": {
        "id": "balanced",
        "label": "Balanced Hybrid ($1.50/task cap)",
        "require_local_gpu": True,
        "allow_cloud_egress": True,
        "platform_max_task_usd": 1.5,
        "tier1_provider": "local-awzeal",
        "description": "Local scout/planner + Fairy-gated BYOK frontier closer.",
    },
    "max": {
        "id": "max",
        "label": "Max Frontier Escalation ($3.50/task cap)",
        "require_local_gpu": True,
        "allow_cloud_egress": True,
        "platform_max_task_usd": 3.5,
        "tier1_provider": "local-awzeal",
        "description": "Local scout + aggressive Fairy-gated frontier closer for hardest tasks.",
    },
}

BYOK_ENV_VARS: dict[str, tuple[str, ...]] = {
    "anthropic": ("ANTHROPIC_API_KEY",),
    "openai": ("OPENAI_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "openrouter": ("OPENROUTER_API_KEY",),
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
        try:
            if cand and Path(cand).is_file():
                return cand
        except OSError:
            continue
    return None


def _ssl_context(url: str) -> ssl.SSLContext | None:
    """Build a strictly verifying TLS context trusting the internal CA when present."""
    if not url.lower().startswith("https://"):
        return None
    ca_file = _resolve_ca_bundle()
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def _probe_json(url: str, timeout: float = 4.0) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return {"ok": False, "status": 0, "error": f"unsupported scheme: {parsed.scheme}"}
    ctx = _ssl_context(url)
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                body = {"raw_len": len(raw)}
            return {"ok": resp.status == 200, "status": resp.status, "body": body}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"ok": False, "status": 0, "error": f"{type(exc).__name__}: {exc}"}


def opencopilot_doctor(
    router_url: str = "https://127.0.0.1:8150",
    harness_url: str = "http://127.0.0.1:8362",
    remote_url: str = "https://opencopilot.dev",
) -> dict[str, Any]:
    """Check local AitherRouter, awsh daemon, CLI binaries, and opencopilot.dev health."""
    r_base = (router_url or "https://127.0.0.1:8150").rstrip("/")
    h_base = (harness_url or "http://127.0.0.1:8362").rstrip("/")
    rem_base = (remote_url or "https://opencopilot.dev").rstrip("/")

    router_presets = _probe_json(f"{r_base}/v1/fusion/presets", timeout=3.0)
    harness_health = _probe_json(f"{h_base}/health", timeout=3.0)
    remote_manifest = _probe_json(f"{rem_base}/api/copilot/manifest", timeout=5.0)
    binaries = {
        name: bool(shutil.which(name)) for name in ("adk", "awsh", "awnode", "awseal", "awwall")
    }
    byok = opencopilot_byok_check()
    ready_mode = (
        "sovereign"
        if router_presets["ok"]
        else ("byok-starter" if byok["configured_count"] > 0 else "setup-needed")
    )
    return {
        "ok": bool(router_presets["ok"] or harness_health["ok"] or remote_manifest["ok"]),
        "recommended_preset": ready_mode,
        "binaries": binaries,
        "checks": {
            "router_presets": {"ok": router_presets["ok"], "status": router_presets["status"]},
            "harness_daemon": {"ok": harness_health["ok"], "status": harness_health["status"]},
            "opencopilot_edge": {"ok": remote_manifest["ok"], "status": remote_manifest["status"]},
        },
        "byok_providers_configured": byok["configured_providers"],
        "quickstart_commands": [
            "pip install aither-adk openaw-copilot",
            "adk quickstart --cloud",
            "adk harness up && awsh",
        ],
    }


def opencopilot_preset_show(
    preset: str = "byok-starter",
    router_url: str = "https://127.0.0.1:8150",
) -> dict[str, Any]:
    """Show details for a Task Engineering / Fusion preset (byok-starter, sovereign, etc.)."""
    key = (preset or "byok-starter").strip().lower()
    r_base = (router_url or "https://127.0.0.1:8150").rstrip("/")
    live = _probe_json(f"{r_base}/v1/fusion/presets", timeout=2.5)
    live_presets: dict[str, Any] = {}
    if live["ok"] and isinstance(live.get("body"), dict):
        for item in live["body"].get("presets") or []:
            if isinstance(item, dict) and item.get("id"):
                live_presets[str(item["id"]).lower()] = item

    selected = live_presets.get(key) or BUILTIN_PRESETS.get(key)
    if not selected:
        return {
            "ok": False,
            "error": f"Unknown preset {key!r}",
            "available_presets": sorted(set(BUILTIN_PRESETS) | set(live_presets)),
        }
    return {
        "ok": True,
        "preset": selected,
        "source": "live_router" if key in live_presets else "builtin_manifest",
        "available_presets": sorted(set(BUILTIN_PRESETS) | set(live_presets)),
    }


def opencopilot_mcp_config(
    client: str = "claude_code",
    include_iris: bool = True,
    include_openaw: bool = True,
) -> dict[str, Any]:
    """Emit copy-paste .mcp.json for opencopilot.dev, mcp.aitherium.com, openaw, and iris."""
    servers: dict[str, Any] = {
        "opencopilot": {
            "type": "http",
            "url": "https://opencopilot.dev/mcp",
        },
        "aitherium": {
            "type": "http",
            "url": "https://mcp.aitherium.com/mcp",
            "headers": {"Authorization": "Bearer ${AITHER_API_KEY}"},
        },
    }
    if include_openaw:
        servers["openaw"] = {
            "type": "http",
            "url": "https://www.openaw.org/mcp",
            "headers": {"Authorization": "Bearer ${OPENAW_PAT}"},
        }
    if include_iris:
        servers["iris-studio"] = {
            "type": "http",
            "url": "https://iris.a30.run/mcp",
            "headers": {"X-Creator-License": "${IRIS_CREATOR_LICENSE}"},
        }
    mcp_json = {"mcpServers": servers}
    return {
        "ok": True,
        "client": (client or "claude_code").strip().lower(),
        "mcp_json": mcp_json,
        "mcp_json_text": json.dumps(mcp_json, indent=2),
        "cli_setup": [
            "adk quickstart --cloud",
            "adk mcp sync-routed",
            "adk pack enable opencopilot-dev",
        ],
    }


def opencopilot_byok_check(keys_file: str = "") -> dict[str, Any]:
    """Audit BYOK frontier provider key presence and 0600 file hygiene (NEVER echoes key values)."""
    path = (
        Path(keys_file).expanduser()
        if (keys_file or "").strip()
        else Path.home() / ".aither" / "provider_keys.json"
    )
    file_keys: dict[str, Any] = {}
    file_exists = path.is_file()
    file_mode_ok: bool | None = None
    if file_exists:
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
            file_mode_ok = (mode & 0o077) == 0
        except OSError as exc:
            logger.debug("stat failed on %s: %s", path, exc)
        try:
            parsed = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(parsed, dict):
                file_keys = parsed
        except (OSError, ValueError) as exc:
            logger.debug("Could not parse provider keys file %s: %s", path, exc)

    providers: dict[str, dict[str, bool]] = {}
    configured: list[str] = []
    for prov, env_names in BYOK_ENV_VARS.items():
        in_env = any(bool((os.environ.get(name) or "").strip()) for name in env_names)
        in_file = bool(str(file_keys.get(prov) or "").strip())
        if not in_file:
            in_file = any(bool(str(file_keys.get(name) or "").strip()) for name in env_names)
        ready = in_env or in_file
        providers[prov] = {"configured": ready, "in_env": in_env, "in_keys_file": in_file}
        if ready:
            configured.append(prov)

    return {
        "ok": True,
        "keys_file": str(path),
        "keys_file_exists": file_exists,
        "keys_file_permissions_strict": file_mode_ok,
        "configured_count": len(configured),
        "configured_providers": configured,
        "providers": providers,
    }
