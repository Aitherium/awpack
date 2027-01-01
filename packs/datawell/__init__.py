# ruff: noqa: N999
"""DataWell Sovereign Lakehouse Pack (`awpack/packs/datawell`) registration."""

from __future__ import annotations

from importlib import util
from pathlib import Path


def _load_tools_module():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = util.spec_from_file_location("awpack_datawell_tools", tools_path)
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


_MOD = _load_tools_module()

TOOL_NAMES = [
    "datawell_catalog_browse",
    "datawell_sql_query",
    "datawell_notebooks_list_export",
    "datawell_jobs_manage",
    "datawell_unity_permissions_audit",
    "datawell_mlflow_experiments",
    "datawell_suite_sync",
]

TOOLS = [getattr(_MOD, name) for name in TOOL_NAMES]


def register(registry) -> int:
    """Register all 7 DataWell lakehouse agent tools."""
    count = 0
    for fn in TOOLS:
        try:
            if hasattr(registry, "register_function"):
                registry.register_function(fn)
            elif hasattr(registry, "register"):
                registry.register(fn)
            elif callable(registry):
                registry(fn)
            count += 1
        except Exception:
            continue
    return count
