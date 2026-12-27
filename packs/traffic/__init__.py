"""AitherOS Traffic Meter & Playground Queue Mode tool pack."""
from __future__ import annotations

from importlib import util
from pathlib import Path

__all__ = [
    "traffic_meter_status",
    "traffic_mode_set",
    "traffic_playground_toggle",
    "register",
]


def _load_tools_module():
    try:
        from . import tools as mod
        return mod
    except ImportError:
        pass
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_traffic_tools", tools_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load tools module from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

traffic_meter_status = _MOD.traffic_meter_status
traffic_mode_set = _MOD.traffic_mode_set
traffic_playground_toggle = _MOD.traffic_playground_toggle

TOOLS = [
    traffic_meter_status,
    traffic_mode_set,
    traffic_playground_toggle,
]


def register(registry) -> int:
    """Register all 3 traffic_* tools on `registry`."""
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
