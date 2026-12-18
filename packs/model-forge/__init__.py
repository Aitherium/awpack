"""Aither Model Forge first-party awpack tool pack registration."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger("awpack.model_forge")

PACK_ID = "model-forge"


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("model_forge_pack_tools", tools_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load tools module from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

forge_discover = _MOD.forge_discover
forge_xray = _MOD.forge_xray
forge_build = _MOD.forge_build
forge_job_status = _MOD.forge_job_status
forge_deploy = _MOD.forge_deploy
forge_undeploy = _MOD.forge_undeploy
forge_list_deployments = _MOD.forge_list_deployments

TOOLS = [
    forge_discover,
    forge_xray,
    forge_build,
    forge_job_status,
    forge_deploy,
    forge_undeploy,
    forge_list_deployments,
]


def register(registry) -> int:
    """Register all 7 Aither Model Forge tools on ``registry``; guard each independently."""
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
            logger.debug("model-forge: skip tool %s: %s", getattr(fn, "__name__", "?"), exc)
    logger.info("Aither Model Forge registered %d tools", count)
    return count
