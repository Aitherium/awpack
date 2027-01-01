# ruff: noqa: N999
"""SereneHR Sovereign HRIS Pack (`awpack/packs/serenehr`) registration."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_serenehr_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOL_NAMES = [
    "serenehr_directory",
    "serenehr_employee_get",
    "serenehr_time_off_query",
    "serenehr_time_off_decision",
    "serenehr_employee_onboard",
    "serenehr_quadlet_render",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]

DEFAULT_SERENEHR_IMAGE = _MOD.DEFAULT_SERENEHR_IMAGE
DEFAULT_SERENEHR_PORT = _MOD.DEFAULT_SERENEHR_PORT
SERENEHR_OIDC_CALLBACK_PATH = _MOD.SERENEHR_OIDC_CALLBACK_PATH
serenehr_directory = _MOD.serenehr_directory
serenehr_employee_get = _MOD.serenehr_employee_get
serenehr_time_off_query = _MOD.serenehr_time_off_query
serenehr_time_off_decision = _MOD.serenehr_time_off_decision
serenehr_employee_onboard = _MOD.serenehr_employee_onboard
serenehr_quadlet_render = _MOD.serenehr_quadlet_render


def register(registry) -> int:
    """Register all 6 SereneHR HRIS agent tools."""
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


__all__ = [
    "DEFAULT_SERENEHR_IMAGE",
    "DEFAULT_SERENEHR_PORT",
    "SERENEHR_OIDC_CALLBACK_PATH",
    "TOOL_NAMES",
    "TOOLS",
    "register",
    *TOOL_NAMES,
]
