# ruff: noqa: N999
"""Fusion Coding tool pack registration."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger("awpack.fusion_coding")

PACK_ID = "fusion-coding"


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("fusion_coding_pack_tools", tools_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load tools module from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

fusion_coding_run = _MOD.fusion_coding_run
fusion_coding_policy = _MOD.fusion_coding_policy
fusion_coding_usage = _MOD.fusion_coding_usage
fusion_coding_deliver = _MOD.fusion_coding_deliver
fusion_coding_awzeal_status = _MOD.fusion_coding_awzeal_status
fusion_coding_autoscale = _MOD.fusion_coding_autoscale
fusion_coding_subworld = _MOD.fusion_coding_subworld

TOOLS = [
    fusion_coding_run,
    fusion_coding_policy,
    fusion_coding_usage,
    fusion_coding_deliver,
    fusion_coding_awzeal_status,
    fusion_coding_autoscale,
    fusion_coding_subworld,
]


def register(registry) -> int:
    """Register all seven fusion_coding_* tools on `registry`."""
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
            logger.debug("fusion-coding: skip tool %s: %s", getattr(fn, "__name__", "?"), exc)
    logger.info("FusionCoding registered %d fusion_coding_* tools", count)
    return count
