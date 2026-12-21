"""Tests for the ``core-workspace`` first-party awdk tool pack."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import yaml
from adk.pack_author import dev_load, validate

PACK_DIR = Path(__file__).resolve().parent.parent


def _dead_url() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    return f"http://127.0.0.1:{port}"


def test_pack_validates_cleanly_pka001_to_pka009():
    for community in (True, False):
        rep = validate(PACK_DIR, community=community)
        assert rep.judged is True
        assert rep.ok is True, f"PKA findings (community={community}): {[str(f) for f in rep.findings]}"
        assert rep.exit_code == 0
        assert rep.manifest["id"] == "core-workspace"


def test_pack_yaml_matches_toolpack_manifest_and_exports():
    pack_yaml = yaml.safe_load((PACK_DIR / "pack.yaml").read_text(encoding="utf-8"))
    toolpack_yaml = yaml.safe_load((PACK_DIR / ".toolpack.yaml").read_text(encoding="utf-8"))

    assert pack_yaml["id"] == toolpack_yaml["id"] == "core-workspace"
    assert pack_yaml["version"] == toolpack_yaml["version"]
    assert pack_yaml["tier"] == toolpack_yaml["tier"] == "free"
    assert isinstance(pack_yaml["tools"], list) and len(pack_yaml["tools"]) >= 20

    res = dev_load(PACK_DIR)
    assert res.ok is True, res.error
    assert res.pack_id == "core-workspace"
    assert res.registered == len(pack_yaml["tools"])
    for tool_name in pack_yaml["tools"]:
        assert tool_name in res.tool_names, f"missing registered tool {tool_name}"


def test_pack_tools_json_contract_and_fail_closed_write_gates(tmp_path: Path, monkeypatch):
    dead = _dead_url()
    monkeypatch.setenv("AWDESK_BRIDGE_URL", dead)
    monkeypatch.setenv("AITHER_HARNESS_URL", dead)
    monkeypatch.setenv("AITHER_OBSCURA_URL", dead)
    monkeypatch.setenv("AITHER_BROWSER_URL", dead)
    monkeypatch.setenv("AITHERONE_URL", dead)
    monkeypatch.setenv("AITHER_STRATA_URL", dead)
    monkeypatch.setenv("AITHERMAIL_URL", dead)
    monkeypatch.setenv("AITHER_ROOM_URL", dead)
    monkeypatch.setenv("AITHER_NODE_URL", dead)
    monkeypatch.setenv("AITHER_NEXUS_URL", dead)
    monkeypatch.setenv("AITHER_DECISIONS_URL", f"{dead}/decisions")
    monkeypatch.setenv("AITHER_CALENDAR_PATH", str(tmp_path / "calendar.json"))
    monkeypatch.setenv("AITHER_DRIVE_DIR", str(tmp_path / "AitherDrive"))
    monkeypatch.setenv("AITHER_CORE_TIMEOUT", "0.3")

    res = dev_load(PACK_DIR)
    assert res.ok is True

    # Import pack tools via standard file-based import
    import importlib.util

    spec = importlib.util.spec_from_file_location("core_workspace_pack_under_test", PACK_DIR / "tools.py")
    assert spec is not None and spec.loader is not None
    tools = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tools)

    # 1. core_status returns valid JSON even when remote services are offline
    st = json.loads(tools.core_status())
    assert st["pillar"] == "core"
    assert set(st["pillars"].keys()) == {"os", "browser", "docs", "files", "calendar", "mail", "messenger", "brain"}
    assert st["pillars"]["calendar"]["ok"] is True

    # 2. Local calendar add + list works cleanly
    ev = json.loads(tools.core_calendar_add_event("Pack Test", "2026-12-23", start_time="11:00"))
    assert ev["ok"] is True
    cal = json.loads(tools.core_calendar_list(date="2026-12-23"))
    assert cal["ok"] is True
    assert cal["count"] == 1

    # 3. Draft never sends; unapproved send is fail-closed gated
    draft = json.loads(tools.core_mail_draft("user@example.com", "Hello", "Draft body"))
    assert draft["ok"] is True
    assert draft["sent"] is False

    send_blocked = json.loads(tools.core_mail_send("user@example.com", "Hello", "Body"))
    assert send_blocked["ok"] is False
    assert send_blocked["requires_approval"] is True
    assert send_blocked["sent"] is False
    assert "decision_card" in send_blocked

    # 4. Shared room post & file delete & company brain ingest are all fail-closed gated
    room_blocked = json.loads(tools.core_room_post("Announcement", channel="general", scope="company"))
    assert room_blocked["ok"] is False
    assert room_blocked["requires_approval"] is True

    del_blocked = json.loads(tools.core_files_delete(str(tmp_path / "sample.txt")))
    assert del_blocked["ok"] is False
    assert del_blocked["requires_approval"] is True

    brain_blocked = json.loads(tools.core_brain_ingest("SOP", "Policy text", scope="company:acme"))
    assert brain_blocked["ok"] is False
    assert brain_blocked["requires_approval"] is True

    # 5. Phone twin fails soft cleanly when awdesk is offline
    ph = json.loads(tools.core_phone_status())
    assert ph["ok"] is False
    assert ph["pillar"] == "phone_twin"
