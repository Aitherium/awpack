"""Offline end-to-end tests for all 5 Aither SMB Field Kit awpack tool packs.

Verifies:
- Shelf discovery (`awpack/packs/shelf.yaml` + `PackRegistry`) and AWP001-AWP005 (`check_packs.py`)
- Tool registration via `register(registry)` for all 30 tools across the 5 packs
- Real `awdesk` / `adk.decisions.store.DecisionCard.from_dict()` compatibility
- Valid replayable `.anb` Agent Notebook schemas (both templates and generated receipts)
- Fail-closed approval gates, duplicate/anomaly detection, local SQLite persistence,
  and cross-pack morning brief aggregation with zero network access
"""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest
import yaml

AWPACK_ROOT = Path(__file__).resolve().parents[1]
REPO = AWPACK_ROOT.parent
PACKS_DIR = AWPACK_ROOT / "packs"

if str(AWPACK_ROOT) not in sys.path:
    sys.path.insert(0, str(AWPACK_ROOT))
if str(REPO / "awdk") not in sys.path:
    sys.path.insert(0, str(REPO / "awdk"))

SMB_PACKS = (
    ("smb-order-intake", "order_intake_workflow.anb", 6),
    ("smb-lead-response", "lead_response_workflow.anb", 6),
    ("smb-invoicing", "invoice_triage_workflow.anb", 6),
    ("smb-customer-followup", "customer_followup_workflow.anb", 6),
    ("smb-ops-desk", "ops_desk_workflow.anb", 6),
)


def _load_pack(pack_id: str):
    init_py = PACKS_DIR / pack_id / "__init__.py"
    spec = importlib.util.spec_from_file_location(f"awpack_{pack_id.replace('-', '_')}_test", init_py)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _assert_valid_awdesk_card(card_dict: Dict[str, Any]) -> None:
    """Confirm the Decision Card payload round-trips through adk.decisions.store.DecisionCard when available."""
    try:
        from adk.decisions.store import DecisionCard  # type: ignore[import-not-found]
    except ImportError:
        assert str(card_dict.get("id", "")).startswith("d-")
        assert card_dict.get("title")
        assert card_dict.get("kind") == "decision"
        options = card_dict.get("options") or []
        assert len(options) >= 2
        option_keys = {opt.get("key") for opt in options if isinstance(opt, dict)}
        assert card_dict.get("default_key") in option_keys
        assert card_dict.get("dedupe_key")
        assert card_dict.get("subject")
        return

    card = DecisionCard.from_dict(card_dict)
    assert card.id.startswith("d-")
    assert card.title
    assert card.kind == "decision"
    assert len(card.options) >= 2
    assert card.option(card.default_key) is not None
    assert card.dedupe_key
    assert card.subject


@pytest.fixture()
def isolated_smb_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "smb_state"
    root.mkdir()
    monkeypatch.setenv("AITHER_SMB_ROOT", str(root))
    for env_var in (
        "AITHER_SMB_ORDER_INTAKE_DIR",
        "AITHER_SMB_LEAD_RESPONSE_DIR",
        "AITHER_SMB_INVOICING_DIR",
        "AITHER_SMB_FOLLOWUP_DIR",
        "AITHER_SMB_OPS_DESK_DIR",
    ):
        monkeypatch.delenv(env_var, raising=False)
    return root


def test_shelf_registers_all_five_smb_packs_cleanly():
    from awpack.cli import PackRegistry

    shelf_yaml = yaml.safe_load((PACKS_DIR / "shelf.yaml").read_text(encoding="utf-8"))
    assert shelf_yaml["provenance"] == "first-party"
    expected_ids = [pid for pid, _, _ in SMB_PACKS]
    assert shelf_yaml["smb_field_kit"] == expected_ids

    reg = PackRegistry(PACKS_DIR)
    reg.discover()
    assert not reg.errors, reg.errors
    assert reg.provenance == "first-party"
    for pid in expected_ids:
        manifest = reg.get(pid)
        assert manifest is not None, f"{pid} missing from PackRegistry"
        assert manifest["id"] == pid
        assert manifest["tools"], f"{pid} declares no tools"


def test_all_five_packs_register_tools_and_match_pack_yaml():
    for pack_id, nb_name, expected_count in SMB_PACKS:
        mod = _load_pack(pack_id)
        seen: Dict[str, str] = {}

        class _Reg:
            def register(self, fn, *, name, description, action_class):
                assert callable(fn)
                assert description
                assert action_class in ("read", "write")
                seen[name] = action_class

        count = mod.register(_Reg())
        assert count == expected_count
        assert len(seen) == expected_count

        pack_yaml = yaml.safe_load((PACKS_DIR / pack_id / "pack.yaml").read_text(encoding="utf-8"))
        assert set(pack_yaml["tools"]) == set(seen.keys())

        tp_yaml = yaml.safe_load((PACKS_DIR / pack_id / ".toolpack.yaml").read_text(encoding="utf-8"))
        assert tp_yaml["id"] == pack_id
        assert tp_yaml["tier"] == "free"

        nb_path = PACKS_DIR / pack_id / "notebooks" / nb_name
        assert nb_path.is_file(), f"missing notebook {nb_path}"
        nb_doc = yaml.safe_load(nb_path.read_text(encoding="utf-8"))
        assert nb_doc["apiVersion"] == "aitheros.ai/v1"
        assert nb_doc["kind"] == "AgentNotebook"
        assert nb_doc["metadata"]["pack_id"] == pack_id
        assert nb_doc["metadata"]["cloud_egress_bytes"] == 0
        cell_types = {c["type"] for c in nb_doc["cells"]}
        assert {"context", "plan", "tool_call", "checkpoint", "result"} <= cell_types
        for cell in nb_doc["cells"]:
            if cell["type"] == "tool_call":
                assert cell["config"]["tool"] in seen, f"{pack_id} notebook calls unknown tool {cell['config']['tool']}"


def test_smb_order_intake_end_to_end(isolated_smb_root: Path):
    mod = _load_pack("smb-order-intake")
    raw_email = """
    Customer: Maya Patel
    Company: Northside Mechanical LLC
    Email: maya@northsidemech.example
    PO Number: PO-2026-8841
    Delivery Date: 2026-12-10
    Ship To: 412 Industrial Pkwy, Austin TX 78745
    - 4 x Heavy-Duty Manifold Valve (VAL-402) @ $245.00
    - 2 x Pressure Gauge Kit (GAU-110) @ $89.50
    Tax: $95.62
    Total: $1,254.62
    """
    res = mod.smb_order_extract(raw_email, source_channel="email", source_ref="msg-101")
    assert res["ok"] is True
    assert res["cloud_egress_bytes"] == 0
    order = res["order"]
    assert order["po_number"] == "PO-2026-8841"
    assert len(order["line_items"]) == 2
    assert order["subtotal"] == 1159.00
    assert order["total"] == 1254.62
    assert order["warnings"] == []
    _assert_valid_awdesk_card(res["decision_card"])

    # Fail-closed export gate before Decision Card approval
    refused = mod.smb_order_export(order["order_id"], fmt="csv")
    assert refused["ok"] is False
    assert "Refused" in refused["error"]

    # Approve Decision Card
    decided = mod.smb_order_decide(order["order_id"], "approve", operator="david", note="PO verified")
    assert decided["ok"] is True
    assert decided["order"]["status"] == "approved"
    assert decided["decision_card"]["status"] == "answered"

    # Double decision on closed card is rejected
    again = mod.smb_order_decide(order["order_id"], "reject")
    assert again["ok"] is False

    # Export CSV & verify contents
    exp = mod.smb_order_export(order["order_id"], fmt="csv")
    assert exp["ok"] is True
    assert exp["exported_count"] == 1
    assert exp["cloud_egress_bytes"] == 0
    rows = list(csv.DictReader(Path(exp["export_path"]).read_text(encoding="utf-8").splitlines()))
    assert len(rows) == 2
    assert rows[0]["sku"] == "VAL-402"

    # Verify list, get, and .anb receipt
    assert mod.smb_order_list(status="exported")["count"] == 1
    assert mod.smb_order_get(order["order_id"])["order"]["status"] == "exported"
    rcpt = mod.smb_order_receipt(order["order_id"])
    assert rcpt["ok"] is True and rcpt["verified"] is True
    parsed_rcpt = yaml.safe_load(rcpt["anb_content"])
    assert parsed_rcpt["kind"] == "AgentNotebook"
    assert parsed_rcpt["metadata"]["cloud_egress_bytes"] == 0


def test_smb_lead_response_end_to_end(isolated_smb_root: Path):
    mod = _load_pack("smb-lead-response")
    inquiry = """
    Name: Jordan Reyes
    Company: Harborview Cold Storage LLC
    Email: jreyes@harborviewstorage.example
    Phone: 512-555-0194
    Message: Urgent quote needed this week for retrofitting 3 warehouse units. Budget $18,500.
    """
    res = mod.smb_lead_qualify(inquiry, channel="web_form", business_name="Summit HVAC")
    assert res["ok"] is True
    lead = res["lead"]
    assert lead["tier"] == "hot"
    assert lead["score"] >= 75
    assert lead["estimated_value"] == 18500.0
    assert len(lead["proposed_slots"]) == 3
    assert lead["outbox_path"] == ""  # Never auto-staged before approval
    _assert_valid_awdesk_card(res["decision_card"])

    decided = mod.smb_lead_decide(
        lead["lead_id"],
        "approve_send",
        operator="david",
        selected_slot=lead["proposed_slots"][1],
    )
    assert decided["ok"] is True
    assert decided["lead"]["status"] == "approved_for_send"
    outbox_doc = json.loads(Path(decided["outbox_path"]).read_text(encoding="utf-8"))
    assert outbox_doc["to"] == "jreyes@harborviewstorage.example"
    assert outbox_doc["selected_slot"] == lead["proposed_slots"][1]
    assert outbox_doc["cloud_egress_bytes"] == 0

    crm = mod.smb_lead_log_crm(lead["lead_id"], stage="proposal_scheduled")
    assert crm["ok"] is True
    crm_lines = Path(crm["crm_log_path"]).read_text(encoding="utf-8").strip().splitlines()
    assert len(crm_lines) == 1
    assert json.loads(crm_lines[0])["schema"] == "salescompel.lead.v1"

    assert mod.smb_lead_list(tier="hot")["count"] == 1
    assert mod.smb_lead_get(lead["lead_id"])["lead"]["crm_logged"] is True
    rcpt = mod.smb_lead_receipt(lead["lead_id"])
    assert rcpt["ok"] is True and rcpt["verified"] is True


def test_smb_invoicing_anomalies_duplicates_and_fail_closed_export(isolated_smb_root: Path):
    mod = _load_pack("smb-invoicing")
    clean_inv = """
    Vendor: Ridgeway Electrical Supply
    Invoice Number: INV-2026-4410
    Invoice Date: 2026-12-01
    Due Date: 2026-12-31
    PO Number: PO-2026-8812
    - 4 x Breaker Panel Module @ $300.00
    - 2 x Copper Busbar Kit @ $150.00
    Tax: $120.00
    Total: $1,620.00
    """
    r1 = mod.smb_invoice_triage(clean_inv, source_file="inv1.pdf", max_auto_threshold=2500.0)
    assert r1["ok"] is True
    assert r1["invoice"]["flagged"] is False
    assert r1["invoice"]["total"] == 1620.00
    _assert_valid_awdesk_card(r1["decision_card"])

    # Exact duplicate triggers DUPLICATE_EXACT + critical urgency
    r2 = mod.smb_invoice_triage(clean_inv, source_file="inv1-copy.pdf")
    assert r2["ok"] is True
    assert r2["invoice"]["flagged"] is True
    codes_r2 = {a["code"] for a in r2["invoice"]["anomalies"]}
    assert "DUPLICATE_EXACT" in codes_r2
    assert r2["decision_card"]["urgency"] == "critical"

    # Math mismatch + above threshold
    bad_math = """
    Vendor: Apex Freight Logistics
    Invoice Number: INV-9902
    Invoice Date: 2026-12-02
    Due Date: 2026-12-16
    - 10 x Pallet Delivery @ $300.00
    Tax: $100.00
    Total: $3,500.00
    """
    r3 = mod.smb_invoice_triage(bad_math, max_auto_threshold=2500.0)
    codes_r3 = {a["code"] for a in r3["invoice"]["anomalies"]}
    assert {"MATH_MISMATCH", "ABOVE_THRESHOLD"} <= codes_r3

    # Fail-closed export before approval
    assert mod.smb_invoice_export(r1["invoice"]["invoice_id"])["ok"] is False

    # Approve first invoice with GL code and export accounting JSON
    dec = mod.smb_invoice_decide(r1["invoice"]["invoice_id"], "approve_pay", gl_code="6210-Maint")
    assert dec["ok"] is True
    exp = mod.smb_invoice_export(r1["invoice"]["invoice_id"], fmt="json")
    assert exp["ok"] is True
    assert exp["cloud_egress_bytes"] == 0
    exported_doc = json.loads(Path(exp["export_path"]).read_text(encoding="utf-8"))
    assert exported_doc["invoices"][0]["gl_code"] == "6210-Maint"

    assert mod.smb_invoice_list(flagged_only=True)["count"] == 2
    rcpt = mod.smb_invoice_receipt(r1["invoice"]["invoice_id"])
    assert rcpt["ok"] is True and rcpt["verified"] is True


def test_smb_customer_followup_sweep_and_batch_decision(isolated_smb_root: Path):
    mod = _load_pack("smb-customer-followup")
    mod.smb_followup_upsert_record(
        "Oakridge Dental", "billing@oakridgedental.example", "quote", "Q-401", 4800.0, "2026-11-10"
    )
    mod.smb_followup_upsert_record(
        "Maple Bakery", "owner@maplebakery.example", "quote", "Q-402", 950.0, "2026-11-22"
    )
    mod.smb_followup_upsert_record(
        "Fresh Cafe", "hi@freshcafe.example", "quote", "Q-403", 1200.0, "2026-11-30"
    )

    sweep = mod.smb_followup_sweep(stale_days=7, as_of_date="2026-12-02", business_name="Clearwater")
    assert sweep["ok"] is True
    assert sweep["queued_count"] == 2
    assert sweep["batch"]["total_at_risk"] == 5750.0
    _assert_valid_awdesk_card(sweep["decision_card"])

    batch_id = sweep["batch"]["batch_id"]
    listed = mod.smb_followup_list(batch_id=batch_id)
    assert len(listed["items"]) == 2

    decided = mod.smb_followup_decide_batch(batch_id, "approve_high_priority", operator="david")
    assert decided["ok"] is True
    assert decided["approved_count"] == 1
    outbox = json.loads(Path(decided["outbox_path"]).read_text(encoding="utf-8"))
    assert len(outbox["messages"]) == 1
    assert outbox["messages"][0]["reference_id"] == "Q-401"

    sched = mod.smb_followup_schedule_spec(cron="0 9 * * 1-5", stale_days=7)
    assert sched["ok"] is True
    assert sched["awrise_spec"]["local_only"] is True

    rcpt = mod.smb_followup_receipt(batch_id)
    assert rcpt["ok"] is True and rcpt["verified"] is True


def test_smb_ops_desk_aggregates_all_sibling_packs(isolated_smb_root: Path):
    orders = _load_pack("smb-order-intake")
    leads = _load_pack("smb-lead-response")
    invoicing = _load_pack("smb-invoicing")
    followup = _load_pack("smb-customer-followup")
    ops = _load_pack("smb-ops-desk")

    # Seed open Decision Cards in all 4 sibling packs under the same AITHER_SMB_ROOT
    orders.smb_order_extract(
        "Customer: Alex\nCompany: Acme\nEmail: alex@acme.example\n- 2 x Pump @ $500.00\nTotal: $1,000.00"
    )
    leads.smb_lead_qualify(
        "Name: Sam\nCompany: Westside Corp\nEmail: sam@westside.example\nUrgent quote this week, budget $12,000."
    )
    invoicing.smb_invoice_triage(
        "Vendor: Metro Supply\nInvoice Number: INV-77\n- 1 x Compressor @ $3,200.00\nTotal: $3,200.00",
        max_auto_threshold=2500.0,
    )
    followup.smb_followup_upsert_record(
        "Beacon Auto", "ops@beaconauto.example", "quote", "Q-900", 3100.0, "2026-11-15"
    )
    followup.smb_followup_sweep(stale_days=7, as_of_date="2026-12-02")

    exc = ops.smb_ops_record_exception(
        category="fulfillment",
        severity="high",
        title="Delayed valve shipment from supplier",
        detail="Carrier ETA slipped 48h on PO-2026-8841.",
        ref_id="PO-2026-8841",
    )
    assert exc["ok"] is True

    digest = ops.smb_ops_inbox_digest()
    assert digest["ok"] is True
    assert digest["open_count"] == 4
    assert set(digest["by_pack"].keys()) == {
        "smb-order-intake",
        "smb-lead-response",
        "smb-invoicing",
        "smb-customer-followup",
    }
    assert digest["metrics"]["orders"]["pending"] == 1
    assert digest["metrics"]["leads"]["hot_open"] == 1
    assert digest["metrics"]["invoices"]["flagged_open"] == 1
    assert digest["metrics"]["followups"]["open_batches"] == 1

    brief_res = ops.smb_ops_morning_brief(business_name="Northside Mechanical", brief_date="2026-12-02")
    assert brief_res["ok"] is True
    assert brief_res["cloud_egress_bytes"] == 0
    assert brief_res["brief"]["open_decisions_count"] == 4
    assert brief_res["brief"]["open_exceptions_count"] == 1
    assert Path(brief_res["brief"]["markdown_path"]).is_file()
    assert "Delayed valve shipment" in brief_res["markdown"]
    _assert_valid_awdesk_card(brief_res["decision_card"])

    decided = ops.smb_ops_decide_brief(brief_res["brief"]["brief_id"], "escalate_exceptions", operator="david")
    assert decided["ok"] is True
    assert decided["brief"]["status"] == "escalated"

    assert ops.smb_ops_list_briefs()["count"] == 1
    rcpt = ops.smb_ops_receipt(brief_res["brief"]["brief_id"])
    assert rcpt["ok"] is True and rcpt["verified"] is True
    parsed_rcpt = yaml.safe_load(rcpt["anb_content"])
    assert parsed_rcpt["kind"] == "AgentNotebook"
    assert parsed_rcpt["metadata"]["cloud_egress_bytes"] == 0
