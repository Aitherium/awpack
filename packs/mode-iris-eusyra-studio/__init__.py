# ruff: noqa: N999
"""Iris x Eusyra Studio Operating Mode Pack (`awpack/packs/mode-iris-eusyra-studio`)."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger(__name__)


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_mode_iris_studio_tools", tools_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load tools module from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOL_NAMES = [
    "studio_mode_status",
    "studio_storyboard_plan",
    "studio_dj_choreo_cue",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]


def register(registry) -> int:
    """Register all 3 Iris x Eusyra Studio mode orchestration tools."""
    count = 0
    for fn in TOOLS:
        try:
            if hasattr(registry, "register_function"):
                registry.register_function(fn)
            elif hasattr(registry, "register"):
                registry.register(fn)
            elif callable(registry):
                registry(fn)
            else:
                logger.debug("Skipping tool %s: registry %r has no register method", fn, registry)
                continue
            count += 1
        except (AttributeError, RuntimeError, TypeError, ValueError) as exc:
            logger.warning(
                "Failed to register studio tool %s: %s",
                getattr(fn, "__name__", fn),
                exc,
            )
    return count
