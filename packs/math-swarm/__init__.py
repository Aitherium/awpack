"""Kernel-Verified Evolutionary Math Swarm tool pack registration."""
from __future__ import annotations

from importlib import util
from pathlib import Path

__all__ = [
    "math_swarm_status",
    "math_swarm_verify_lean",
    "math_swarm_verify_witness",
    "math_swarm_run",
    "math_swarm_dispatch_cloud",
    "register",
]


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_math_swarm_tools", tools_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load tools module from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

math_swarm_status = _MOD.math_swarm_status
math_swarm_verify_lean = _MOD.math_swarm_verify_lean
math_swarm_verify_witness = _MOD.math_swarm_verify_witness
math_swarm_run = _MOD.math_swarm_run
math_swarm_dispatch_cloud = _MOD.math_swarm_dispatch_cloud

TOOLS = [
    math_swarm_status,
    math_swarm_verify_lean,
    math_swarm_verify_witness,
    math_swarm_run,
    math_swarm_dispatch_cloud,
]


def register(registry) -> int:
    """Register all 5 math_swarm_* tools on `registry`."""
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
                continue
            count += 1
        except Exception:  # noqa: BLE001
            continue
    return count
