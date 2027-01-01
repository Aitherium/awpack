"""Unit tests for awpack/packs/hydra-autopilot."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import stat
import time
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_hydra_autopilot_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_hydra_autopilot_validate_and_dev_load_6_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR, community=False)
    assert rep.ok, [str(f) for f in rep.findings]
    assert len(rep.findings) == 0

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    assert loaded.registered == 6
    expected = {
        "hydra_morning_brief",
        "hydra_dispatch_event",
        "hydra_trust_policy",
        "hydra_execute_playbook",
        "hydra_rollback_receipt",
        "hydra_earned_autonomy_report",
    }
    assert set(loaded.tool_names) == expected


def test_dispatch_event_hmac_replay_dedup_and_brief(tmp_path):
    tools = _load_tools()
    state_file = tmp_path / "hydra_state.json"
    secret = "pack-test-webhook-secret-2026"
    payload = json.dumps({"offer_id": "OFF-1", "employee_name": "Alan Turing"})
    ts = str(int(time.time()))
    sig = "sha256=" + hmac.new(
        secret.encode("utf-8"), f"{ts}.{payload}".encode("utf-8"), hashlib.sha256
    ).hexdigest()
    plain_sig = "sha256=" + hmac.new(
        secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    # Untimestamped plain HMAC MUST fail when timestamp is provided!
    bad_fallthrough = tools.hydra_dispatch_event(
        head="signxline",
        event_type="offer.signed",
        payload_json=payload,
        workspace_id="aitherium",
        idempotency_key="evt-offer-1",
        signature=plain_sig,
        timestamp=ts,
        webhook_secret=secret,
        state_path=str(state_file),
    )
    assert bad_fallthrough["ok"] is False

    # Non-finite timestamp fails closed
    bad_nan = tools.hydra_dispatch_event(
        head="signxline",
        event_type="offer.signed",
        payload_json=payload,
        workspace_id="aitherium",
        idempotency_key="evt-offer-1",
        signature=sig,
        timestamp="NaN",
        webhook_secret=secret,
        state_path=str(state_file),
    )
    assert bad_nan["ok"] is False

    # Valid timestamped HMAC succeeds and queues T1 Decision Card
    res = tools.hydra_dispatch_event(
        head="signxline",
        event_type="offer.signed",
        payload_json=payload,
        workspace_id="aitherium",
        idempotency_key="evt-offer-1",
        signature=sig,
        timestamp=ts,
        webhook_secret=secret,
        state_path=str(state_file),
    )
    assert res["ok"] is True
    assert res["duplicate"] is False
    assert res["trust_tier"] == "T1"
    assert res["requires_decision_card"] is True
    assert stat.S_IMODE(os.stat(state_file).st_mode) == 0o600

    # Duplicate idempotency key deduplicates cleanly
    dup = tools.hydra_dispatch_event(
        head="signxline",
        event_type="offer.signed",
        payload_json=payload,
        workspace_id="aitherium",
        idempotency_key="evt-offer-1",
        signature=sig,
        timestamp=ts,
        webhook_secret=secret,
        state_path=str(state_file),
    )
    assert dup["ok"] is True
    assert dup["duplicate"] is True

    # Morning brief reflects 1 pending T1 card
    brief = tools.hydra_morning_brief(workspace_id="aitherium", state_path=str(state_file))
    assert brief["ok"] is True
    assert brief["summary"]["t1_pending"] == 1


def test_trust_policy_hard_floors_execute_rollback_and_earned_autonomy(tmp_path):
    tools = _load_tools()
    state_file = tmp_path / "hydra_state.json"

    # Hard T2 floors refuse downgrade
    for pb in ("terminate_kill_switch", "cve_to_patch"):
        denied = tools.hydra_trust_policy(
            workspace_id="aitherium",
            action="set",
            playbook=pb,
            tier="T1",
            approved=True,
            decision_card_id="d-abcd2345",
            state_path=str(state_file),
        )
        assert denied["ok"] is False

    # Policy mutation fails closed without Decision Card
    pending_pol = tools.hydra_trust_policy(
        workspace_id="aitherium",
        action="set",
        playbook="ticket_to_kb",
        tier="T0",
        state_path=str(state_file),
    )
    assert pending_pol["mutated"] is False
    assert pending_pol["requires_decision_card"] is True

    # With Decision Card, policy updates to T0
    updated_pol = tools.hydra_trust_policy(
        workspace_id="aitherium",
        action="set",
        playbook="ticket_to_kb",
        tier="T0",
        approved=True,
        decision_card_id=pending_pol["card_id"],
        state_path=str(state_file),
    )
    assert updated_pol["ok"] is True
    assert updated_pol["policy"]["tier"] == "T0"

    # Execute T2 playbook fails closed until approved
    pending_exec = tools.hydra_execute_playbook(
        playbook="cve_to_patch",
        payload_json='{"cve_id":"CVE-2026-4242","package":"zlib"}',
        workspace_id="aitherium",
        state_path=str(state_file),
    )
    assert pending_exec["status"] == "pending_approval"
    assert pending_exec["trust_tier"] == "T2"
    assert pending_exec["batch_approvable"] is False

    executed = tools.hydra_execute_playbook(
        playbook="cve_to_patch",
        payload_json='{"cve_id":"CVE-2026-4242","package":"zlib"}',
        workspace_id="aitherium",
        approved=True,
        decision_card_id=pending_exec["card_id"],
        approved_by="sec_lead",
        state_path=str(state_file),
    )
    assert executed["ok"] is True
    assert executed["status"] == "executed"
    r1 = executed["receipt"]
    rid = executed["receipt_id"]

    # Execute R2 at T0 (ticket_to_kb) so R2 chains off R1
    r2_res = tools.hydra_execute_playbook(
        playbook="ticket_to_kb",
        payload_json='{"ticket_id":"INC-200"}',
        workspace_id="aitherium",
        state_path=str(state_file),
    )
    assert r2_res["ok"] is True
    r2 = r2_res["receipt"]
    assert r2["prev_hash"] == r1["receipt_hash"]

    # Rollback R1 fails closed without Decision Card, then appends chained RB off R2
    rb_pending = tools.hydra_rollback_receipt(
        receipt_id=rid,
        workspace_id="aitherium",
        reason="canary_regression",
        state_path=str(state_file),
    )
    assert rb_pending["mutated"] is False
    assert rb_pending["requires_decision_card"] is True

    rb_done = tools.hydra_rollback_receipt(
        receipt_id=rid,
        workspace_id="aitherium",
        reason="canary_regression",
        approved=True,
        decision_card_id=rb_pending["card_id"],
        state_path=str(state_file),
    )
    assert rb_done["ok"] is True
    assert rb_done["status"] == "rolled_back"
    assert rb_done["target_receipt_hash"] == r1["receipt_hash"]
    assert rb_done["rollback_receipt"]["prev_hash"] == r2["receipt_hash"]

    # Subsequent R3 chains cleanly off RB without breaking R1 -> R2 -> RB -> R3!
    r3_res = tools.hydra_execute_playbook(
        playbook="ticket_to_kb",
        payload_json='{"ticket_id":"INC-201"}',
        workspace_id="aitherium",
        state_path=str(state_file),
    )
    assert r3_res["ok"] is True
    assert r3_res["receipt"]["prev_hash"] == rb_done["receipt_hash"]
    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted["receipts"][rid]["receipt_hash"] == r1["receipt_hash"]
    assert all(tools._verify_receipt_hash(r) for r in persisted["receipts"].values())

    # Earned Autonomy reaches promotion after 30 untouched approvals on deal_to_delivery
    for i in range(30):
        res = tools.hydra_execute_playbook(
            playbook="deal_to_delivery",
            payload_json=json.dumps({"deal_id": f"D-{i}"}),
            workspace_id="aitherium",
            idempotency_key=f"ea-{i}",
            approved=True,
            decision_card_id="d-2345abcdefgh",
            state_path=str(state_file),
        )
        assert res["ok"] is True

    report = tools.hydra_earned_autonomy_report(
        workspace_id="aitherium",
        playbook="deal_to_delivery",
        state_path=str(state_file),
    )
    assert report["ok"] is True
    assert report["report"]["promotion_eligible"] is True
    assert report["report"]["suggested_tier"] == "T0"
