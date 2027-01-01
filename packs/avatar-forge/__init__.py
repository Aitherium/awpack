# ruff: noqa: N999 -- directory name is the pack id (avatar-forge), loaded by file path
"""Aither Avatar Forge first-party awpack tool pack registration."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger("awpack.avatar_forge")

PACK_ID = "avatar-forge"


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("avatar_forge_pack_tools", tools_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load tools module from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

avatar_forge_catalog = _MOD.avatar_forge_catalog
avatar_forge_create = _MOD.avatar_forge_create
avatar_forge_status = _MOD.avatar_forge_status
avatar_forge_debut_live = _MOD.avatar_forge_debut_live
avatar_forge_verify_local = _MOD.avatar_forge_verify_local

TOOLS = [
    avatar_forge_catalog,
    avatar_forge_create,
    avatar_forge_status,
    avatar_forge_debut_live,
    avatar_forge_verify_local,
]

__all__ = [
    "PACK_ID",
    "TOOLS",
    "avatar_forge_catalog",
    "avatar_forge_create",
    "avatar_forge_status",
    "avatar_forge_debut_live",
    "avatar_forge_verify_local",
    "register",
]


def register(registry) -> int:
    """Register all 5 Avatar Forge tools on ``registry``; guard each independently."""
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
            logger.debug("avatar-forge: skip tool %s: %s", getattr(fn, "__name__", "?"), exc)
    logger.info("Aither Avatar Forge registered %d tools", count)
    return count
