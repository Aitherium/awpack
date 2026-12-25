# ruff: noqa: N999
"""Aither HomeOS Ambient OS, Home & Media Pack (`awpack/packs/home-ops`)."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger(__name__)


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_home_ops_tools", tools_path)
    assert spec and spec.loader
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOL_NAMES = [
    "widget_add",
    "widget_list",
    "widget_remove",
    "widget_undo",
    "ha_entity_state",
    "ha_trigger_action",
    "media_organize_library",
    "media_recommend",
    "life_remember_preference",
    "life_recall_profile",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]


def register(registry) -> int:
    """Register all 10 home-ops ambient OS, Home Assistant, media & life memory tools."""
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
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to register home-ops tool %s: %s", fn.__name__, exc)
    return count
