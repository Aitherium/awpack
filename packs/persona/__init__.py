"""persona tool pack registration — Desk / Persona desktop VRM avatar & fairies bridge."""

from __future__ import annotations

import logging
from importlib import util
from pathlib import Path
from typing import Any

logger = logging.getLogger("awpack.persona")


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("persona_toolpack_tools", tools_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load persona tools from {tools_path}")
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

persona_status = _MOD.persona_status
persona_animate = _MOD.persona_animate
persona_set_character = _MOD.persona_set_character
persona_speak_state = _MOD.persona_speak_state
persona_audio_level = _MOD.persona_audio_level
persona_mute_microphone = _MOD.persona_mute_microphone
persona_mute_output = _MOD.persona_mute_output

TOOLS = (
    persona_status,
    persona_animate,
    persona_set_character,
    persona_speak_state,
    persona_audio_level,
    persona_mute_microphone,
    persona_mute_output,
)

_ACTION_CLASS = {"persona_status": "read"}


def register(registry: Any) -> int:
    """Register all 7 persona agent tools; guard each registration independently."""
    count = 0
    for fn in TOOLS:
        try:
            action_class = _ACTION_CLASS.get(fn.__name__, "write")
            if hasattr(registry, "register"):
                try:
                    registry.register(
                        fn,
                        name=fn.__name__,
                        description=(fn.__doc__ or "").strip(),
                        action_class=action_class,
                    )
                except TypeError:
                    registry.register(fn)
            elif hasattr(registry, "register_function"):
                registry.register_function(fn)
            elif callable(registry):
                registry(fn)
            else:
                continue
            count += 1
        except Exception as exc:  # noqa: BLE001 - a registry refusal must not kill agent boot
            logger.warning("persona: could not register %s (%s)", fn.__name__, exc)
    return count
