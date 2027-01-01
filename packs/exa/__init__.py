# ruff: noqa: N999
"""Exa Agentic Web Search & Deep Research tool pack (`awpack/packs/exa`)."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_exa_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

EXA_LLM_SYSTEM_PROMPT_GUIDANCE = _MOD.EXA_LLM_SYSTEM_PROMPT_GUIDANCE
EXA_OBJECTIVE_DESCRIPTION = _MOD.EXA_OBJECTIVE_DESCRIPTION

exa_web_search = _MOD.exa_web_search
exa_get_contents = _MOD.exa_get_contents
exa_deep_research_start = _MOD.exa_deep_research_start
exa_deep_research_status = _MOD.exa_deep_research_status
exa_deep_research_cancel = _MOD.exa_deep_research_cancel
exa_status = _MOD.exa_status

TOOL_NAMES = [
    "exa_web_search",
    "exa_get_contents",
    "exa_deep_research_start",
    "exa_deep_research_status",
    "exa_deep_research_cancel",
    "exa_status",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]

_READ_TOOLS = {
    "exa_web_search",
    "exa_get_contents",
    "exa_deep_research_start",
    "exa_deep_research_status",
    "exa_status",
}


def register(registry) -> int:
    """Register all 6 Exa agentic web search & deep research tools."""
    count = 0
    for fn in TOOLS:
        try:
            if hasattr(registry, "register_function"):
                registry.register_function(fn)
            elif hasattr(registry, "register"):
                registry.register(
                    fn,
                    name=fn.__name__,
                    description=(fn.__doc__ or "").strip(),
                    action_class="read" if fn.__name__ in _READ_TOOLS else "write",
                )
            elif callable(registry):
                registry(fn)
            count += 1
        except Exception:
            continue
    return count
