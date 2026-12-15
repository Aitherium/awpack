"""awpatch signed security-patch tool pack registration."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpatch_toolpack_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOLS = [
    _MOD.awpatch_verify,
    _MOD.awpatch_status,
    _MOD.awpatch_apply,
    _MOD.awpatch_rollback,
    _MOD.awpatch_export_awpack,
]


def register(registry) -> int:
    """Register all 5 awpatch agent tools; guard each registration independently."""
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
