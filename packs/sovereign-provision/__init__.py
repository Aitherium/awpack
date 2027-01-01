# ruff: noqa: N999
"""First-party Sovereign Instance Provisioner awpack."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any


def _load_tools():
    p = Path(__file__).resolve().parent / "tools.py"
    spec = importlib.util.spec_from_file_location("sovereign_provision_tools", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_t = _load_tools()

sovereign_plan_instance = _t.sovereign_plan_instance
sovereign_deploy_instance = _t.sovereign_deploy_instance
sovereign_list_instances = _t.sovereign_list_instances
sovereign_verify_instance_health = _t.sovereign_verify_instance_health

TOOLS = [
    sovereign_plan_instance,
    sovereign_deploy_instance,
    sovereign_list_instances,
    sovereign_verify_instance_health,
]


def register(registry: Any) -> int:
    """Register Sovereign Instance Provisioner tools on an awdk/adk registry."""
    count = 0
    for fn in TOOLS:
        if hasattr(registry, "register_function"):
            registry.register_function(fn)
            count += 1
        elif hasattr(registry, "register"):
            registry.register(fn)
            count += 1
        elif isinstance(registry, dict):
            registry[fn.__name__] = fn
            count += 1
    return count


__all__ = ["TOOLS", "register"] + [fn.__name__ for fn in TOOLS]
