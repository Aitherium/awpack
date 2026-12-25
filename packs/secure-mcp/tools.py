"""Tools for deploying and verifying a fail-closed self-hosted MCP server."""

from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)
_HOST_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,253}$")


def secure_mcp_plan(
    data_dirs: Optional[list[str]] = None,
    packs: Optional[list[str]] = None,
    expose_mode: str = "local",
    host: str = "127.0.0.1",
    port: int = 8182,
) -> dict[str, Any]:
    """Build a fail-closed deployment plan for a self-hosted MCP server on your machine."""
    mode = (expose_mode or "local").strip().lower()
    if mode not in ("local", "a30.link", "a30.services", "mesh"):
        return {
            "ok": False,
            "error": (
                f"Unsupported expose_mode {mode!r}; use local, a30.link, a30.services, or mesh"
            ),
        }
    safe_port = max(1024, min(int(port), 65535))
    dirs = [str(Path(d).expanduser()) for d in (data_dirs or []) if str(d).strip()]
    pack_list = [str(p).strip() for p in (packs or ["aither-brain-mcp"]) if str(p).strip()]
    primitives = {
        name: bool(shutil.which(name))
        for name in ("adk", "awnode", "awseal", "awwall", "awtunnel", "awrun")
    }
    steps = [
        {
            "step": 1,
            "title": "Authenticate via RFC 8628 device flow",
            "command": "adk login",
        },
        {
            "step": 2,
            "title": "Enable requested tool packs",
            "command": " && ".join(f"adk pack enable {p}" for p in pack_list),
        },
        {
            "step": 3,
            "title": "Enforce fail-closed egress allowlist (awwall)",
            "command": (
                "awwall allow idp.aitherium.com && "
                "awwall allow mcp.aitherium.com && awwall list"
            ),
        },
        {
            "step": 4,
            "title": "Seal workspace & pack manifests with Ed25519 (awseal)",
            "command": "awseal sign ~/.aither/packs --subject secure-mcp-packs",
        },
        {
            "step": 5,
            "title": "Start machine-wide MCP hub (awnode)",
            "command": f"awnode hub serve --host {host} --port {safe_port}",
        },
    ]
    if mode in ("a30.link", "a30.services"):
        steps.append(
            {
                "step": 6,
                "title": f"Expose authenticated HTTPS tunnel via {mode}",
                "command": f"awtunnel expose {safe_port}",
            }
        )
    elif mode == "mesh":
        steps.append(
            {
                "step": 6,
                "title": "Bind MCP hub over encrypted AitherMesh WireGuard overlay",
                "command": "awtunnel mesh status",
            }
        )

    return {
        "ok": True,
        "expose_mode": mode,
        "listen": f"{host}:{safe_port}",
        "data_dirs": dirs,
        "packs": pack_list,
        "primitives_installed": primitives,
        "steps": steps,
    }


def _load_awwall_hosts(policy_path: Path) -> tuple[bool, set[str]]:
    if not policy_path.is_file():
        return False, set()
    try:
        data = json.loads(policy_path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError) as exc:
        logger.debug("Could not parse awwall policy %s: %s", policy_path, exc)
        return False, set()
    allowed: set[str] = set()
    if isinstance(data, dict):
        for key in ("allow", "allowed", "hosts", "rules"):
            raw = data.get(key)
            if isinstance(raw, list):
                for item in raw:
                    if isinstance(item, str) and item.strip():
                        allowed.add(item.strip().lower())
                    elif isinstance(item, dict):
                        h = str(item.get("host") or item.get("domain") or "").strip().lower()
                        if h and str(item.get("action") or "allow").lower() == "allow":
                            allowed.add(h)
    return True, allowed


def secure_mcp_allowlist_check(
    hosts: list[str],
    policy_file: str = "",
) -> dict[str, Any]:
    """Evaluate target hosts against the fail-closed awwall egress allowlist policy."""
    if not isinstance(hosts, list) or not hosts:
        return {"ok": False, "error": "hosts must be a non-empty list of hostnames"}
    path = (
        Path(policy_file).expanduser()
        if (policy_file or "").strip()
        else Path.home() / ".awwall" / "policy.json"
    )
    loaded, allowed_hosts = _load_awwall_hosts(path)
    verdicts: list[dict[str, Any]] = []
    all_allowed = True
    for raw in hosts:
        h = str(raw or "").strip().lower()
        if not h or not _HOST_RE.match(h):
            verdicts.append({"host": h, "allowed": False, "reason": "invalid_host_syntax"})
            all_allowed = False
            continue
        matched = h in allowed_hosts or any(
            pat.startswith("*.") and h.endswith(pat[1:]) for pat in allowed_hosts
        )
        verdicts.append(
            {
                "host": h,
                "allowed": matched,
                "reason": "allowlist_match" if matched else "fail_closed_default_deny",
            }
        )
        if not matched:
            all_allowed = False
    return {
        "ok": True,
        "fail_closed": True,
        "policy_file": str(path),
        "policy_loaded": loaded,
        "all_allowed": all_allowed,
        "verdicts": verdicts,
    }


def secure_mcp_seal_verify(
    target_dir: str,
    pubkey_hex: str = "",
) -> dict[str, Any]:
    """Verify an Ed25519 awseal.json directory seal fail-closed (exit 0/1/2)."""
    tdir = Path(target_dir).expanduser()
    if not tdir.is_dir():
        return {
            "ok": False,
            "exit_code": 2,
            "verdict": "unjudgeable",
            "error": f"Directory not found: {tdir}",
        }
    seal_file = tdir / "awseal.json"
    if not seal_file.is_file():
        return {
            "ok": False,
            "exit_code": 2,
            "verdict": "missing_seal",
            "target_dir": str(tdir),
            "error": "awseal.json not present — run `awseal sign <dir>` first",
        }
    awseal_bin = shutil.which("awseal")
    if not awseal_bin:
        return {
            "ok": False,
            "exit_code": 2,
            "verdict": "unjudgeable",
            "target_dir": str(tdir),
            "error": "awseal binary not found on PATH",
        }
    cmd = [awseal_bin, "verify", str(tdir)]
    if (pubkey_hex or "").strip():
        cmd.extend(["--key", pubkey_hex.strip()])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "ok": False,
            "exit_code": 2,
            "verdict": "unjudgeable",
            "error": f"{type(exc).__name__}: {exc}",
        }
    verdict = (
        "verified"
        if proc.returncode == 0
        else ("failed" if proc.returncode == 1 else "unjudgeable")
    )
    return {
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "verdict": verdict,
        "target_dir": str(tdir),
        "stdout": (proc.stdout or "").strip()[:500],
        "stderr": (proc.stderr or "").strip()[:500],
    }


def secure_mcp_client_config(
    endpoint_url: str = "https://mcp.aitherium.com/mcp",
    server_name: str = "aither-secure-mcp",
    auth_env_var: str = "AITHER_MCP_TOKEN",
) -> dict[str, Any]:
    """Emit a safe .mcp.json snippet referencing bearer tokens via env var indirection only."""
    url = (endpoint_url or "https://mcp.aitherium.com/mcp").strip()
    name = re.sub(r"[^a-zA-Z0-9._-]+", "-", (server_name or "aither-secure-mcp").strip())
    env_var = re.sub(r"[^A-Z0-9_]+", "_", (auth_env_var or "AITHER_MCP_TOKEN").strip().upper())
    mcp_json = {
        "mcpServers": {
            name: {
                "type": "http",
                "url": url,
                "headers": {
                    "Authorization": f"Bearer ${{{env_var}}}",
                },
            }
        }
    }
    return {
        "ok": True,
        "server_name": name,
        "endpoint_url": url,
        "mcp_json": mcp_json,
        "mcp_json_text": json.dumps(mcp_json, indent=2),
        "cli_sync_command": "adk mcp sync-routed",
    }
