"""Aither Flight Recorder first-party awpack tool pack registration."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger("awpack.flight_recorder")

PACK_ID = "flight-recorder"


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("flight_recorder_pack_tools", tools_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load tools module from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

bb_diagnostics = _MOD.bb_diagnostics
bb_capture_incident = _MOD.bb_capture_incident
bb_shadow_replay = _MOD.bb_shadow_replay
bb_diagnose_escalate = _MOD.bb_diagnose_escalate
bb_verify_receipt = _MOD.bb_verify_receipt
bb_canary_rollback = _MOD.bb_canary_rollback

TOOLS = [
    bb_diagnostics,
    bb_capture_incident,
    bb_shadow_replay,
    bb_diagnose_escalate,
    bb_verify_receipt,
    bb_canary_rollback,
]


def register(registry) -> int:
    """Register all 6 Flight Recorder tools on ``registry``; guard each independently."""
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
        except Exception as exc:  # noqa: BLE001
            logger.debug(
                "flight-recorder: skip tool %s: %s",
                getattr(fn, "__name__", "?"),
                exc,
            )
    logger.info("Aither Flight Recorder registered %d tools", count)
    return count
