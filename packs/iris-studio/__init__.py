# ruff: noqa: N999
"""Iris x Eusyra Creator Studio public shelf tool pack (`awpack/packs/iris-studio`)."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_iris_studio_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOL_NAMES = [
    "iris_studio_engines",
    "iris_studio_generate_art",
    "iris_studio_generate_music",
    "iris_studio_generate_music_video",
    "iris_studio_job_status",
    "iris_studio_list_jobs",
    "iris_studio_mcp_config",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]


def register(registry) -> int:
    """Register all 7 public Iris x Eusyra Creator Studio tools."""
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
