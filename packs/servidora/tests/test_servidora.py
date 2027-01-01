"""Unit tests for awpack/packs/servidora."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_servidora_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeHTTPResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def test_servidora_validates_first_party_and_registers_all_7_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "servidora_list_incidents",
        "servidora_incident_draft",
        "servidora_table_query",
        "servidora_table_upsert",
        "servidora_ops_query",
        "servidora_action_dispatch",
        "servidora_quadlet_render",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_servidora_table_upsert_decision_card_gate_and_query(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "servidora.json"

    bad_short = tools.servidora_table_upsert(short_description="x", ledger_path=str(ledger))
    assert bad_short["ok"] is False

    bad_table = tools.servidora_table_upsert(
        short_description="Valid incident",
        table="../etc/passwd",
        ledger_path=str(ledger),
    )
    assert bad_table["ok"] is False

    bad_state = tools.servidora_table_upsert(
        short_description="Valid incident",
        state="bogus",
        ledger_path=str(ledger),
    )
    assert bad_state["ok"] is False

    pending = tools.servidora_table_upsert(
        short_description="Database failover on primary cluster",
        table="incident",
        priority="1",
        state="new",
        assignment_group="sre-oncall",
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending_approval"
    assert pending["requires_decision_card"] is True
    assert pending["mutated"] is False
    assert stat.S_IMODE(os.stat(ledger).st_mode) == 0o600

    created = tools.servidora_table_upsert(
        short_description="Database failover on primary cluster",
        table="incident",
        priority="1",
        state="in_progress",
        assignment_group="sre-oncall",
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert created["ok"] is True
    assert created["status"] == "created"
    assert created["mutated"] is True
    assert created["record"]["number"] == "INC0000001"
    sys_id = created["record"]["sys_id"]

    updated = tools.servidora_table_upsert(
        short_description="Database failover resolved on primary cluster",
        table="incident",
        record_id=sys_id,
        priority="1",
        state="resolved",
        assignment_group="sre-oncall",
        approved=True,
        decision_card_id="dc_servidora_update_1",
        ledger_path=str(ledger),
    )
    assert updated["ok"] is True
    assert updated["status"] == "updated"
    assert updated["record"]["state"] == "resolved"

    listed = tools.servidora_table_query(
        table="incident",
        state="resolved",
        query="failover",
        ledger_path=str(ledger),
    )
    assert listed["ok"] is True
    assert listed["count"] == 1
    assert listed["records"][0]["sys_id"] == sys_id

    stats = tools.servidora_ops_query(resource="stats", table="incident", ledger_path=str(ledger))
    assert stats["ok"] is True
    assert stats["stats"]["count"] == 1
    assert stats["stats"]["by_state"]["resolved"] == 1


def test_servidora_ops_and_action_dispatch_cover_all_endpoints(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "servidora_ops.json"

    for res_name, expected_prefix in [
        ("stats", "/api/now/stats/incident"),
        ("attachments", "/api/now/attachment"),
        ("catalog", "/api/sn_sc/servicecatalog/items"),
        ("sla", "/api/servidora/1/sla"),
        ("flows", "/api/servidora/1/flows"),
        ("reports", "/api/servidora/1/reports"),
        ("problems", "/api/servidora/1/problems"),
    ]:
        out = tools.servidora_ops_query(
            resource=res_name,
            table="incident",
            ledger_path=str(ledger),
        )
        assert out["ok"] is True
        assert out["endpoint"].startswith(expected_prefix), out

    pending = tools.servidora_action_dispatch(
        action="problem_create",
        payload={"short_description": "Recurring TLS handshake reset"},
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["mutated"] is False
    assert pending["requires_decision_card"] is True

    dispatched = tools.servidora_action_dispatch(
        action="problem_create",
        payload={"short_description": "Recurring TLS handshake reset"},
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert dispatched["ok"] is True
    assert dispatched["mutated"] is True
    assert dispatched["endpoint"] == "/api/servidora/1/problems"

    problems = tools.servidora_ops_query(resource="problems", ledger_path=str(ledger))
    assert problems["ok"] is True
    assert problems["count"] == 1
    assert problems["items"][0]["number"] == "PRB0000001"

    att = tools.servidora_action_dispatch(
        action="attachment_meta",
        table="incident",
        target_id="inc_01",
        payload={"file_name": "heap.log", "content_type": "text/plain"},
        approved=True,
        decision_card_id="dc_att_1",
        ledger_path=str(ledger),
    )
    assert att["ok"] is True
    assert att["endpoint"] == "/api/now/attachment/file"

    imp = tools.servidora_action_dispatch(
        action="import_record",
        table="u_cmdb_import",
        payload={"u_name": "db-01"},
        approved=True,
        decision_card_id="dc_imp_1",
        ledger_path=str(ledger),
    )
    assert imp["ok"] is True
    assert imp["endpoint"] == "/api/now/import/u_cmdb_import"

    cat = tools.servidora_action_dispatch(
        action="catalog_order",
        target_id="laptop_dev",
        payload={"quantity": 1},
        approved=True,
        decision_card_id="dc_cat_1",
        ledger_path=str(ledger),
    )
    assert cat["ok"] is True
    assert cat["endpoint"] == "/api/sn_sc/servicecatalog/items/laptop_dev/order_now"

    flow = tools.servidora_action_dispatch(
        action="flow_trigger",
        target_id="p1_escalation",
        approved=True,
        decision_card_id="dc_flow_1",
        ledger_path=str(ledger),
    )
    assert flow["ok"] is True
    assert flow["endpoint"] == "/api/servidora/1/flows/p1_escalation/trigger"

    sla = tools.servidora_action_dispatch(
        action="sla_ack",
        target_id="sla_p1_15m",
        approved=True,
        decision_card_id="dc_sla_1",
        ledger_path=str(ledger),
    )
    assert sla["ok"] is True
    assert sla["endpoint"] == "/api/servidora/1/sla/sla_p1_15m/acknowledge"

    rep = tools.servidora_action_dispatch(
        action="report_run",
        target_id="mttr_weekly",
        approved=True,
        decision_card_id="dc_rep_1",
        ledger_path=str(ledger),
    )
    assert rep["ok"] is True
    assert rep["endpoint"] == "/api/servidora/1/reports/mttr_weekly/run"


def test_servidora_live_https_guards_and_mocked_transport():
    tools = _load_tools()

    bad_http = tools.servidora_table_query(servidora_url="http://servidora.local")
    assert bad_http["ok"] is False

    bad_creds = tools.servidora_table_query(servidora_url="https://user:pass@servidora.example.com")
    assert bad_creds["ok"] is False

    bad_meta = tools.servidora_table_query(servidora_url="https://169.254.169.254")
    assert bad_meta["ok"] is False

    captured = {}

    def _fake_open(self, req, timeout=5.0):
        captured["url"] = req.full_url
        captured["method"] = req.get_method()
        return _FakeHTTPResponse(
            json.dumps({"result": [{"sys_id": "abc123", "number": "INC0001"}]}).encode("utf-8")
        )

    with patch("urllib.request.OpenerDirector.open", _fake_open):
        live = tools.servidora_table_query(
            table="incident",
            state="new",
            servidora_url="https://servidora.acme.example",
        )
    assert live["ok"] is True
    assert live["source"] == "live"
    assert live["count"] == 1
    assert captured["method"] == "GET"
    assert captured["url"].startswith("https://servidora.acme.example/api/now/table/incident?")


def test_servidora_quadlet_render_zero_secrets_and_oidc_callback():
    tools = _load_tools()
    res = tools.servidora_quadlet_render(
        hostname="servidora.acme.example",
        oidc_issuer="https://acme.auth.example.com",
        oidc_client_id="servidora-prod",
        sophidora_url="https://sophidora.acme.example",
    )
    assert res["ok"] is True
    assert res["oidc_callback_url"] == "https://servidora.acme.example/api/servidora/1/oidc/callback"
    assert res["oidc_settings"]["issuer"] == "https://acme.auth.example.com/"
    assert "aither-servidora.container" in res["units"]
    assert "aither-servidora.env.example" in res["units"]
    assert "zeroauthy-oidc.json" in res["units"]
    assert "tunnel-routes.snippet.yaml" in res["units"]
    assert "ReadOnly=true" in res["units"]["aither-servidora.container"]
    assert "SERVIDORA_SOPHIDORA_URL=https://sophidora.acme.example" in (
        res["units"]["aither-servidora.container"]
    )
    assert "<SET_FROM_SECRET_STORE>" in res["units"]["aither-servidora.env.example"]

    bad_issuer = tools.servidora_quadlet_render(oidc_issuer="http://insecure.local")
    assert bad_issuer["ok"] is False
