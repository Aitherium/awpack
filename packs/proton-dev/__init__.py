# ruff: noqa: N999 -- pack id directory name loaded by path
"""Proton for Developers (`proton-dev`) first-party awdk tool pack."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger("awpack.proton_dev")

PACK_ID = "proton-dev"


def _load_tools_module():
    try:
        from . import tools as _mod  # type: ignore[import-not-found]
        return _mod
    except ImportError:
        tools_path = Path(__file__).resolve().parent / "tools.py"
        spec = util.spec_from_file_location("proton_dev_toolpack_tools", tools_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Could not load tools module from {tools_path}")
        mod = util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


_MOD = _load_tools_module()

proton_pass_status = _MOD.proton_pass_status
proton_pass_list = _MOD.proton_pass_list
proton_pass_get_secret = _MOD.proton_pass_get_secret
proton_pass_mirror_sync = _MOD.proton_pass_mirror_sync
proton_pass_agent_audit = _MOD.proton_pass_agent_audit
proton_drive_list = _MOD.proton_drive_list
proton_drive_upload = _MOD.proton_drive_upload
proton_escrow_status = _MOD.proton_escrow_status
proton_lumo_chat = _MOD.proton_lumo_chat

TOOLS = [
    proton_pass_status,
    proton_pass_list,
    proton_pass_get_secret,
    proton_pass_mirror_sync,
    proton_pass_agent_audit,
    proton_drive_list,
    proton_drive_upload,
    proton_escrow_status,
    proton_lumo_chat,
]


def register(registry) -> int:
    """Register all 9 proton_* tools; guard each registration independently."""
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
        except Exception as exc:  # noqa: BLE001 -- one bad tool must not sink the pack
            logger.debug(
                "proton-dev: skip tool %s: %s",
                getattr(fn, "__name__", "?"),
                exc,
            )
    logger.info("proton-dev registered %d tools", count)
    return count


__all__ = [
    "PACK_ID",
    "TOOLS",
    "proton_drive_list",
    "proton_drive_upload",
    "proton_escrow_status",
    "proton_lumo_chat",
    "proton_pass_agent_audit",
    "proton_pass_get_secret",
    "proton_pass_list",
    "proton_pass_mirror_sync",
    "proton_pass_status",
    "register",
]
