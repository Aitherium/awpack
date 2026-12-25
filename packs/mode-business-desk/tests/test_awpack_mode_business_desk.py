"""Unit tests for awpack/packs/mode-business-desk."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_mode_business_desk_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mode_business_desk_validates_and_registers_all_3_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "business_desk_status",
        "business_desk_morning_brief",
        "business_desk_workflow_plan",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_mode_business_desk_status_brief_and_plan(tmp_path):
    tools = _load_tools()
    st = tools.business_desk_status()
    assert st["ok"] is True
    assert st["missing_packs"] == []

    ledger = tmp_path / "crm.json"
    ledger.write_text(
        json.dumps(
            {
                "deals": [{"deal_id": "d1", "stage": "proposal", "est_value_usd": 12000}],
                "pending_cards": [{"card_id": "dc_1"}],
            }
        ),
        encoding="utf-8",
    )
    brief = tools.business_desk_morning_brief(ledger_path=str(ledger), draft_dir=str(tmp_path))
    assert brief["ok"] is True
    assert brief["open_pipeline_usd"] == 12000.0
    assert brief["pending_crm_decision_cards"] == 1

    plan = tools.business_desk_workflow_plan("Qualify inbound sales lead and schedule reply email")
    assert plan["ok"] is True
    packs_used = [s["pack"] for s in plan["steps"]]
    assert "salescompel" in packs_used
    assert "aither-mail-calendar" in packs_used
