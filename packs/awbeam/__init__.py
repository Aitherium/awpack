"""awbeam sovereign remote desktop & streaming tool pack registration."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awbeam_toolpack_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOLS = [
    _MOD.awbeam_hosts,
    _MOD.awbeam_host_health,
    _MOD.awbeam_canary_nvenc,
    _MOD.awbeam_connect_info,
    _MOD.awbeam_assist_session,
    _MOD.awbeam_recover_host,
]


def register(registry) -> int:
    """Register all 6 awbeam agent tools; guard each registration independently."""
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
