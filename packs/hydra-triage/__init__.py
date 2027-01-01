# ruff: noqa: N999
"""Hydra Autonomous Triage & Fix Loop Pack (`awpack/packs/hydra-triage`) registration."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger(__name__)


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_hydra_triage_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOL_NAMES = [
    "hydra_triage_security_incident",
    "hydra_triage_support_conversation",
    "hydra_triage_decide",
    "hydra_triage_list_runs",
    "hydra_triage_quarantine_check",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]


def register(registry) -> int:
    """Register all 5 Hydra Autonomous Triage & Fix Loop agent tools."""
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
        except Exception as exc:
            logger.debug("Skipping registration for %s: %s", getattr(fn, "__name__", fn), exc)
            continue
    return count
