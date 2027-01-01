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
    assert st["packs"]["servidora"] is True
    assert st["packs"]["sophidora"] is True
    assert st["packs"]["greetwell"] is True
    assert st["packs"]["datawell"] is True
    assert st["composed_count"] == 15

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
    srv_ledger = tmp_path / "servidora.json"
    srv_ledger.write_text(
        json.dumps(
            {
                "records": [{"sys_id": "inc_1", "table": "incident", "state": "in_progress"}],
                "pending_cards": [{"card_id": "dc_srv_1"}],
            }
        ),
        encoding="utf-8",
    )
    sop_ledger = tmp_path / "sophidora.json"
    sop_ledger.write_text(
        json.dumps(
            {
                "pages": [{"page_id": "pg_1", "title": "Failover Runbook"}],
                "pending_cards": [{"card_id": "dc_sop_1"}],
            }
        ),
        encoding="utf-8",
    )
    gw_ledger = tmp_path / "greetwell.json"
    gw_ledger.write_text(
        json.dumps(
            {
                "conversations": [{"id": "conv_1", "state": "open"}],
                "pending_cards": [{"card_id": "dc_gw_1"}],
            }
        ),
        encoding="utf-8",
    )
    dw_ledger = tmp_path / "datawell.json"
    dw_ledger.write_text(
        json.dumps(
            {
                "sync_receipts": [{"sync_id": "dws_1", "source_pack": "greetwell"}],
                "pending_cards": [{"card_id": "dc_dw_1"}],
            }
        ),
        encoding="utf-8",
    )
    brief = tools.business_desk_morning_brief(
        ledger_path=str(ledger),
        draft_dir=str(tmp_path),
        servidora_ledger_path=str(srv_ledger),
        sophidora_ledger_path=str(sop_ledger),
        greetwell_ledger_path=str(gw_ledger),
        datawell_ledger_path=str(dw_ledger),
    )
    assert brief["ok"] is True
    assert brief["open_pipeline_usd"] == 12000.0
    assert brief["pending_crm_decision_cards"] == 1
    assert brief["open_incident_count"] == 1
    assert brief["pending_servidora_decision_cards"] == 1
    assert brief["wiki_article_count"] == 1
    assert brief["pending_sophidora_decision_cards"] == 1
    assert brief["open_support_conversation_count"] == 1
    assert brief["pending_greetwell_decision_cards"] == 1
    assert brief["lakehouse_sync_count"] == 1
    assert brief["pending_datawell_decision_cards"] == 1

    plan = tools.business_desk_workflow_plan(
        "Qualify inbound sales lead, open P1 outage incident ticket, "
        "triage customer support inbox, run lakehouse SQL analytics, "
        "update runbook wiki, and schedule reply email"
    )
    assert plan["ok"] is True
    packs_used = [s["pack"] for s in plan["steps"]]
    assert "salescompel" in packs_used
    assert "servidora" in packs_used
    assert "sophidora" in packs_used
    assert "greetwell" in packs_used
    assert "datawell" in packs_used
    assert "aither-mail-calendar" in packs_used


def test_mode_business_desk_default_greetwell_and_datawell_paths(tmp_path, monkeypatch):
    tools = _load_tools()
    gw_spec = importlib.util.spec_from_file_location(
        "awpack_greetwell_tools_path_check",
        PACK_DIR.parent / "greetwell" / "tools.py",
    )
    dw_spec = importlib.util.spec_from_file_location(
        "awpack_datawell_tools_path_check",
        PACK_DIR.parent / "datawell" / "tools.py",
    )
    assert gw_spec and gw_spec.loader and dw_spec and dw_spec.loader
    gw_mod = importlib.util.module_from_spec(gw_spec)
    dw_mod = importlib.util.module_from_spec(dw_spec)
    gw_spec.loader.exec_module(gw_mod)
    dw_spec.loader.exec_module(dw_mod)

    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("GREETWELL_LEDGER_PATH", raising=False)
    monkeypatch.delenv("DATAWELL_LEDGER_PATH", raising=False)

    gw_default = gw_mod._resolve_ledger()
    dw_default = dw_mod._resolve_ledger()
    gw_default.parent.mkdir(parents=True, exist_ok=True)
    dw_default.parent.mkdir(parents=True, exist_ok=True)
    gw_default.write_text(
        json.dumps(
            {
                "conversations": [{"id": "c_default", "state": "open"}],
                "pending_cards": [{"card_id": "dc_gw_def"}],
            }
        ),
        encoding="utf-8",
    )
    dw_default.write_text(
        json.dumps(
            {
                "sync_receipts": [{"sync_id": "dws_def", "source_pack": "greetwell"}],
                "pending_cards": [{"card_id": "dc_dw_def"}],
            }
        ),
        encoding="utf-8",
    )

    brief = tools.business_desk_morning_brief()
    assert brief["ok"] is True
    assert brief["open_support_conversation_count"] == 1
    assert brief["pending_greetwell_decision_cards"] == 1
    assert brief["lakehouse_sync_count"] == 1
    assert brief["pending_datawell_decision_cards"] == 1
