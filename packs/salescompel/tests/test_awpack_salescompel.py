"""Unit tests for awpack/packs/salescompel."""

from __future__ import annotations

import importlib.util
import os
import stat
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_salescompel_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_salescompel_validates_and_registers_all_3_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "crm_pipeline_summary",
        "crm_lead_upsert",
        "crm_deal_advance",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_salescompel_decision_card_gated_upsert_advance_and_summary(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "crm.json"

    pending = tools.crm_lead_upsert(
        company="Acme Civil",
        contact_name="Jordan Lee",
        contact_email="jordan@acme.example",
        est_value_usd=25000,
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending_approval"
    assert pending["mutated"] is False
    assert stat.S_IMODE(os.stat(ledger).st_mode) == 0o600

    created = tools.crm_lead_upsert(
        company="Acme Civil",
        contact_name="Jordan Lee",
        contact_email="jordan@acme.example",
        est_value_usd=25000,
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert created["ok"] is True
    assert created["mutated"] is True
    deal_id = created["deal"]["deal_id"]

    blocked_adv = tools.crm_deal_advance(deal_id, "proposal", ledger_path=str(ledger))
    assert blocked_adv["mutated"] is False
    assert blocked_adv["requires_decision_card"] is True

    adv = tools.crm_deal_advance(
        deal_id,
        "proposal",
        reason="SOW delivered",
        approved=True,
        decision_card_id=blocked_adv["card_id"],
        ledger_path=str(ledger),
    )
    assert adv["ok"] is True
    assert adv["new_stage"] == "proposal"

    with patch.object(tools, "_probe_salescompel_http", return_value=200):
        summary = tools.crm_pipeline_summary(ledger_path=str(ledger))
    assert summary["ok"] is True
    assert summary["deal_count"] == 1
    assert summary["total_value_usd"] == 25000.0
    assert summary["by_stage"]["proposal"]["count"] == 1
