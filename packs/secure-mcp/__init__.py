# ruff: noqa: N999
"""Core Secure MCP Server Pack (`awpack/packs/secure-mcp`) registration."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_secure_mcp_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOL_NAMES = [
    "secure_mcp_plan",
    "secure_mcp_allowlist_check",
    "secure_mcp_seal_verify",
    "secure_mcp_client_config",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]


def register(registry) -> int:
    """Register all 4 secure-mcp tools."""
    count = 0
    for fn in TOOLS:
        try:
            if hasattr(registry, "register_function"):
                registry.register_function(fn)
            elif hasattr(registry, "register"):
                registry.register(fn)
            elif callable(registry):
                registry(fn)
            count += 1
        except Exception:
            continue
    return count
