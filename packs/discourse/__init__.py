"""First-party awpack tool pack for awdiscourse."""
from __future__ import annotations

from importlib import util
from pathlib import Path

__all__ = [
    "discourse_about",
    "discourse_categories",
    "discourse_chat_channels",
    "discourse_chat_messages",
    "discourse_create_topic",
    "discourse_draft_reply",
    "discourse_latest",
    "discourse_oidc_config",
    "discourse_post_reply",
    "discourse_quadlet_render",
    "discourse_safeguards_annual_report",
    "discourse_safeguards_verify_egress",
    "discourse_safeguards_verify_seal",
    "discourse_search",
    "discourse_send_chat_message",
    "discourse_signx_draft_note",
    "discourse_signx_oidc_config",
    "discourse_topic",
    "register",
]


def _load_tools_module():
    try:
        from . import tools as mod
        return mod
    except ImportError:
        pass
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_discourse_tools", tools_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load tools module from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

discourse_about = _MOD.discourse_about
discourse_categories = _MOD.discourse_categories
discourse_chat_channels = _MOD.discourse_chat_channels
discourse_chat_messages = _MOD.discourse_chat_messages
discourse_create_topic = _MOD.discourse_create_topic
discourse_draft_reply = _MOD.discourse_draft_reply
discourse_latest = _MOD.discourse_latest
discourse_oidc_config = _MOD.discourse_oidc_config
discourse_post_reply = _MOD.discourse_post_reply
discourse_quadlet_render = _MOD.discourse_quadlet_render
discourse_safeguards_annual_report = _MOD.discourse_safeguards_annual_report
discourse_safeguards_verify_egress = _MOD.discourse_safeguards_verify_egress
discourse_safeguards_verify_seal = _MOD.discourse_safeguards_verify_seal
discourse_search = _MOD.discourse_search
discourse_send_chat_message = _MOD.discourse_send_chat_message
discourse_signx_draft_note = _MOD.discourse_signx_draft_note
discourse_signx_oidc_config = _MOD.discourse_signx_oidc_config
discourse_topic = _MOD.discourse_topic

TOOLS = [
    discourse_about,
    discourse_categories,
    discourse_chat_channels,
    discourse_chat_messages,
    discourse_create_topic,
    discourse_draft_reply,
    discourse_latest,
    discourse_oidc_config,
    discourse_post_reply,
    discourse_quadlet_render,
    discourse_safeguards_annual_report,
    discourse_safeguards_verify_egress,
    discourse_safeguards_verify_seal,
    discourse_search,
    discourse_send_chat_message,
    discourse_signx_draft_note,
    discourse_signx_oidc_config,
    discourse_topic,
]


def register(registry) -> int:
    """Register all 18 discourse_* tools on `registry`."""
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
