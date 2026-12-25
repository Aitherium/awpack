"""Unit tests for awpack/packs/salescompel (0600 ledger fallback + live REST Opportunity sync)."""

from __future__ import annotations

import importlib.util
import json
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


def test_salescompel_decision_card_gated_upsert_advance_and_summary(tmp_path, monkeypatch):
    monkeypatch.delenv("SALESCOMPEL_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv("SALESCOMPEL_BEARER_TOKEN", raising=False)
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
    assert created["live_synced"] is False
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
    assert summary["sync_mode"] == "local"
    assert summary["deal_count"] == 1
    assert summary["total_value_usd"] == 25000.0
    assert summary["by_stage"]["proposal"]["count"] == 1


def test_salescompel_live_rest_opportunity_sync_and_zero_secret_leaks(tmp_path, monkeypatch):
    secret_token = "sc_live_bearer_secret_xyz_998877"
    monkeypatch.setenv("SALESCOMPEL_ACCESS_TOKEN", secret_token)
    tools = _load_tools()
    ledger = tmp_path / "live_crm.json"
    calls: list[tuple[str, str, dict | None]] = []

    def fake_rest(method, path, *, base_url="", api_version="", access_token="", body=None, timeout=8.0):
        assert access_token == secret_token
        calls.append((method, path, body))
        if method == "POST" and path == "/sobjects/Opportunity":
            return 201, {"id": "006LIVE001", "success": True}
        if method == "PATCH" and path == "/sobjects/Opportunity/006LIVE001":
            return 204, {}
        if method == "GET" and path == "/sobjects/Opportunity":
            return 200, {
                "records": [
                    {
                        "Id": "006LIVE001",
                        "Name": "Garg Bridge BIM",
                        "StageName": "Closed Won",
                        "Amount": 95000,
                        "Account": {"Name": "Garg Consulting"},
                    }
                ]
            }
        raise AssertionError(f"Unexpected REST call: {method} {path}")

    with patch.object(tools, "_salescompel_rest_json", side_effect=fake_rest):
        # Decision Card gate MUST still block unapproved writes before touching live API
        pending = tools.crm_lead_upsert(
            company="Garg Consulting",
            contact_name="Jason Garg",
            contact_email="jason@garg.example",
            stage="proposal",
            est_value_usd=95000,
            ledger_path=str(ledger),
            base_url="https://crm.aitherium.com",
        )
        assert pending["mutated"] is False
        assert calls == []

        created = tools.crm_lead_upsert(
            company="Garg Consulting",
            contact_name="Jason Garg",
            contact_email="jason@garg.example",
            stage="proposal",
            est_value_usd=95000,
            approved=True,
            decision_card_id=pending["card_id"],
            ledger_path=str(ledger),
            base_url="https://crm.aitherium.com",
        )
        assert created["ok"] is True
        assert created["live_synced"] is True
        assert created["salescompel_opportunity_id"] == "006LIVE001"
        assert secret_token not in json.dumps(created)
        assert secret_token not in ledger.read_text(encoding="utf-8")

        adv = tools.crm_deal_advance(
            created["deal"]["deal_id"],
            "closed_won",
            reason="Signed MSA via SignXLine",
            approved=True,
            decision_card_id="dc_stage_live1",
            ledger_path=str(ledger),
            base_url="https://crm.aitherium.com",
        )
        assert adv["ok"] is True
        assert adv["live_synced"] is True
        assert adv["salescompel_opportunity_id"] == "006LIVE001"
        assert secret_token not in json.dumps(adv)

        summary = tools.crm_pipeline_summary(
            ledger_path=str(ledger),
            base_url="https://crm.aitherium.com",
        )
        assert summary["ok"] is True
        assert summary["sync_mode"] == "live"
        assert summary["live_synced"] is True
        assert summary["deal_count"] == 1
        assert summary["total_value_usd"] == 95000.0
        assert summary["by_stage"]["closed_won"]["count"] == 1
        assert secret_token not in json.dumps(summary)


def test_salescompel_live_rest_failure_degrades_to_local_fallback_without_leaking_token(tmp_path, monkeypatch):
    secret_token = "sc_secret_never_leak_445566"
    monkeypatch.setenv("SALESCOMPEL_ACCESS_TOKEN", secret_token)
    tools = _load_tools()
    ledger = tmp_path / "fallback_crm.json"

    def broken_rest(*args, **kwargs):
        raise RuntimeError(f"upstream failed with Bearer {secret_token}")

    with (
        patch.object(tools, "_salescompel_rest_json", side_effect=broken_rest),
        patch.object(tools, "_probe_salescompel_http", return_value=503),
    ):
        summary = tools.crm_pipeline_summary(ledger_path=str(ledger), base_url="https://crm.aitherium.com")

    assert summary["ok"] is True
    assert summary["sync_mode"] == "local_fallback"
    assert summary["live_synced"] is False
    assert "live_sync_error" in summary
    assert "[REDACTED]" in summary["live_sync_error"]
    assert secret_token not in json.dumps(summary)
