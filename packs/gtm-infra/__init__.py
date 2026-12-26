"""First-party Headless GTM Infrastructure awpack (openAW + AitherGenesis)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any


def _load_tools_mod():
    tools_path = Path(__file__).resolve().parent / "tools.py"
    spec = importlib.util.spec_from_file_location("gtm_infra_tools", tools_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_t = _load_tools_mod()

gtm_overview = _t.gtm_overview
gtm_upsert_company = _t.gtm_upsert_company
gtm_list_companies = _t.gtm_list_companies
gtm_upsert_contact = _t.gtm_upsert_contact
gtm_list_contacts = _t.gtm_list_contacts
gtm_create_ticket = _t.gtm_create_ticket
gtm_define_object_schema = _t.gtm_define_object_schema
gtm_upsert_record = _t.gtm_upsert_record
gtm_list_records = _t.gtm_list_records
gtm_log_activity = _t.gtm_log_activity
gtm_create_workflow = _t.gtm_create_workflow
gtm_list_workflow_runs = _t.gtm_list_workflow_runs

TOOLS = [
    gtm_overview,
    gtm_upsert_company,
    gtm_list_companies,
    gtm_upsert_contact,
    gtm_list_contacts,
    gtm_create_ticket,
    gtm_define_object_schema,
    gtm_upsert_record,
    gtm_list_records,
    gtm_log_activity,
    gtm_create_workflow,
    gtm_list_workflow_runs,
]


def register(registry: Any) -> int:
    """Register Headless GTM Infrastructure tools on an awdk/adk tool registry."""
    count = 0
    for fn in TOOLS:
        if hasattr(registry, "register_function"):
            registry.register_function(fn)
            count += 1
        elif hasattr(registry, "register"):
            registry.register(fn)
            count += 1
        elif isinstance(registry, dict):
            registry[fn.__name__] = fn
            count += 1
    return count


__all__ = ["TOOLS", "register"] + [fn.__name__ for fn in TOOLS]
