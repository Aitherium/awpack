# ruff: noqa: N999
"""Greetwell Sovereign Support Desk Pack (`awpack/packs/greetwell`) registration."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_greetwell_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOL_NAMES = [
    "greetwell_list_conversations",
    "greetwell_get_conversation",
    "greetwell_reply_conversation",
    "greetwell_escalate_ticket",
    "greetwell_help_center_search",
    "greetwell_widget_config",
    "greetwell_manage_tags_segments",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]


def register(registry) -> int:
    """Register all 7 Greetwell customer support agent tools."""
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
