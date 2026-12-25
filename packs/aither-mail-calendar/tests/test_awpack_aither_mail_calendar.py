"""Unit tests for awpack/packs/aither-mail-calendar."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_aither_mail_calendar_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_aither_mail_calendar_validates_and_registers_all_4_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR, community=False)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "mail_calendar_status",
        "mail_draft_reply",
        "mail_send_confirmed",
        "calendar_propose_slots",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_mail_decision_card_gate_blocks_until_approved(tmp_path):
    tools = _load_tools()
    drafts = tmp_path / "drafts"
    decisions = tmp_path / "decisions"
    decisions.mkdir()

    draft = tools.mail_draft_reply(
        to="client@example.com",
        subject="Proposal Follow-Up",
        body="Attached is the updated timeline.",
        draft_dir=str(drafts),
    )
    assert draft["ok"] is True
    assert draft["requires_decision_card"] is True
    assert draft["sent"] is False
    mode = stat.S_IMODE(os.stat(draft["draft_path"]).st_mode)
    assert mode == 0o600

    blocked = tools.mail_send_confirmed(
        draft["draft_id"],
        draft_dir=str(drafts),
        decision_dir=str(decisions),
    )
    assert blocked["ok"] is False
    assert blocked["reason"] == "decision_card_required"

    card_path = decisions / f"{draft['card_id']}.json"
    card_path.write_text(json.dumps({"verdict": "approved"}), encoding="utf-8")

    ok = tools.mail_send_confirmed(
        draft["draft_id"],
        draft_dir=str(drafts),
        decision_dir=str(decisions),
    )
    assert ok["ok"] is True
    assert Path(ok["receipt_path"]).is_file()


def test_calendar_propose_slots_avoids_busy_windows():
    tools = _load_tools()
    res = tools.calendar_propose_slots(
        date_start="2027-01-04",
        days=2,
        duration_minutes=30,
        busy_slots=[{"start": "2027-01-04T10:00:00+00:00", "end": "2027-01-04T10:30:00+00:00"}],
    )
    assert res["ok"] is True
    starts = [s["start"] for s in res["slots"]]
    assert "2027-01-04T10:00:00+00:00" not in starts
    assert "2027-01-04T14:00:00+00:00" in starts
