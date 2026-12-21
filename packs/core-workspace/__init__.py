# ruff: noqa: N999
"""Core-8 Workspace (``core-workspace``) first-party ``awdk`` tool pack."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path

logger = logging.getLogger("awpack.core_workspace")

PACK_ID = "core-workspace"


def _load_tools_module():
    try:
        from . import tools as _mod  # type: ignore[import-not-found]
        return _mod
    except ImportError:
        tools_path = Path(__file__).resolve().parent / "tools.py"
        spec = util.spec_from_file_location("core_workspace_toolpack_tools", tools_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Could not load tools module from {tools_path}")
        mod = util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


_MOD = _load_tools_module()

core_status = _MOD.core_status
core_search = _MOD.core_search
core_browser_status = _MOD.core_browser_status
core_docs_list = _MOD.core_docs_list
core_docs_read = _MOD.core_docs_read
core_docs_save = _MOD.core_docs_save
core_files_list = _MOD.core_files_list
core_files_sync_status = _MOD.core_files_sync_status
core_files_sync_now = _MOD.core_files_sync_now
core_files_delete = _MOD.core_files_delete
core_calendar_list = _MOD.core_calendar_list
core_calendar_add_event = _MOD.core_calendar_add_event
core_mail_status = _MOD.core_mail_status
core_mail_inbox = _MOD.core_mail_inbox
core_mail_search = _MOD.core_mail_search
core_mail_draft = _MOD.core_mail_draft
core_mail_send = _MOD.core_mail_send
core_room_messages = _MOD.core_room_messages
core_room_post = _MOD.core_room_post
core_brain_search = _MOD.core_brain_search
core_brain_ingest = _MOD.core_brain_ingest
core_brain_ontology = _MOD.core_brain_ontology
core_phone_status = _MOD.core_phone_status
core_phone_apps = _MOD.core_phone_apps
core_phone_open_app = _MOD.core_phone_open_app

TOOLS = list(_MOD.TOOLS)


def register(registry) -> int:
    """Register all Core-8 Workspace tools on ``registry``; guard each independently."""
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
            logger.debug("core-workspace: skip tool %s: %s", getattr(fn, "__name__", "?"), exc)
    logger.info("core-workspace registered %d tools", count)
    return count


__all__ = [
    "PACK_ID",
    "TOOLS",
    "core_brain_ingest",
    "core_brain_ontology",
    "core_brain_search",
    "core_browser_status",
    "core_calendar_add_event",
    "core_calendar_list",
    "core_docs_list",
    "core_docs_read",
    "core_docs_save",
    "core_files_delete",
    "core_files_list",
    "core_files_sync_now",
    "core_files_sync_status",
    "core_mail_draft",
    "core_mail_inbox",
    "core_mail_search",
    "core_mail_send",
    "core_mail_status",
    "core_phone_apps",
    "core_phone_open_app",
    "core_phone_status",
    "core_room_messages",
    "core_room_post",
    "core_search",
    "core_status",
    "register",
]
