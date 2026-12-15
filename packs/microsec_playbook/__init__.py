"""Awzeal MicroSec Autonomous Setup Playbook tool pack registration."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("microsec_playbook_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOLS = [
    _MOD.microsec_playbook_preflight,
    _MOD.microsec_playbook_build_runtime,
    _MOD.microsec_playbook_bootstrap_soc,
    _MOD.microsec_playbook_verify_e2e,
    _MOD.microsec_playbook_stage_hf,
]


def register(registry) -> int:
    """Register all 5 autonomous MicroSec playbook tools independently."""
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
