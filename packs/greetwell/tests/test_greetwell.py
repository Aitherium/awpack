"""Unit tests for awpack/packs/greetwell."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import socket
import stat
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_greetwell_tools_test",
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


def test_greetwell_validates_first_party_and_registers_all_7_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "greetwell_list_conversations",
        "greetwell_get_conversation",
        "greetwell_reply_conversation",
        "greetwell_escalate_ticket",
        "greetwell_help_center_search",
        "greetwell_widget_config",
        "greetwell_manage_tags_segments",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_greetwell_conversations_reply_escalation_and_tags_decision_cards(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "greetwell.json"

    bad_id = tools.greetwell_get_conversation("../secret", ledger_path=str(ledger))
    assert bad_id["ok"] is False

    pending = tools.greetwell_reply_conversation(
        conversation_id="conv_101",
        body="Investigating your SSO login issue now.",
        message_type="comment",
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["mutated"] is False
    assert pending["requires_decision_card"] is True
    assert stat.S_IMODE(os.stat(ledger).st_mode) == 0o600

    replied = tools.greetwell_reply_conversation(
        conversation_id="conv_101",
        body="Investigating your SSO login issue now.",
        message_type="comment",
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert replied["ok"] is True
    assert replied["mutated"] is True

    fetched = tools.greetwell_get_conversation("conv_101", ledger_path=str(ledger))
    assert fetched["ok"] is True
    assert len(fetched["conversation"]["parts"]) == 1

    listed = tools.greetwell_list_conversations(
        state="open", query="SSO", ledger_path=str(ledger)
    )
    assert listed["ok"] is True
    assert listed["count"] == 1

    esc_pending = tools.greetwell_escalate_ticket(
        title="Customer SSO callback 502",
        conversation_id="conv_101",
        target_system="servidora",
        priority="urgent",
        ledger_path=str(ledger),
    )
    assert esc_pending["ok"] is True
    assert esc_pending["mutated"] is False

    esc_ok = tools.greetwell_escalate_ticket(
        title="Customer SSO callback 502",
        conversation_id="conv_101",
        target_system="servidora",
        priority="urgent",
        approved=True,
        decision_card_id=esc_pending["card_id"],
        ledger_path=str(ledger),
    )
    assert esc_ok["ok"] is True
    assert esc_ok["mutated"] is True
    assert esc_ok["ticket"]["target_endpoint"] == "/api/now/table/incident"

    gid_ok = tools.greetwell_escalate_ticket(
        title="Widget mobile keyboard overlap",
        conversation_id="conv_101",
        target_system="gidora",
        project_or_table="SUP",
        approved=True,
        decision_card_id="dc_gw_gid_1",
        ledger_path=str(ledger),
    )
    assert gid_ok["ok"] is True
    assert gid_ok["ticket"]["target_endpoint"] == "/rest/api/3/issue"

    tag_pending = tools.greetwell_manage_tags_segments(
        action="attach_tag",
        tag_name="sso-p1",
        conversation_id="conv_101",
        ledger_path=str(ledger),
    )
    assert tag_pending["mutated"] is False

    tag_ok = tools.greetwell_manage_tags_segments(
        action="attach_tag",
        tag_name="sso-p1",
        conversation_id="conv_101",
        approved=True,
        decision_card_id=tag_pending["card_id"],
        ledger_path=str(ledger),
    )
    assert tag_ok["ok"] is True
    assert tag_ok["mutated"] is True

    segs = tools.greetwell_manage_tags_segments(action="list_segments", ledger_path=str(ledger))
    assert segs["ok"] is True
    assert segs["count"] >= 2


def test_greetwell_help_center_widget_and_ssrf_dns_guards(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "gw_widget.json"

    hc = tools.greetwell_help_center_search(
        sync_sophidora_space="HELP", ledger_path=str(ledger)
    )
    assert hc["ok"] is True
    assert hc["sophidora_sync"]["space_id"] == "HELP"

    bad_origin = tools.greetwell_widget_config(
        action="update",
        allowed_origins=["http://insecure.example"],
        approved=True,
        decision_card_id="dc_1",
        ledger_path=str(ledger),
    )
    assert bad_origin["ok"] is False

    upd = tools.greetwell_widget_config(
        action="update",
        workspace_title="Acme Help",
        allowed_origins=["https://app.acme.example"],
        sophidora_kb_space="HELP",
        approved=True,
        decision_card_id="dc_w_1",
        ledger_path=str(ledger),
    )
    assert upd["ok"] is True
    assert upd["widget"]["allowed_origins"] == ["https://app.acme.example"]

    # SSRF guards: http, embedded creds, metadata IP, loopback, DNS rebinding to private IP
    for bad_url in (
        "http://greetwell.example",
        "https://user:pass@greetwell.example",
        "https://169.254.169.254",
        "https://127.0.0.1",
        "https://100.64.0.10",
    ):
        assert tools.greetwell_list_conversations(greetwell_url=bad_url)["ok"] is False

    rebind_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
    with patch("socket.getaddrinfo", return_value=rebind_info):
        res = tools.greetwell_list_conversations(greetwell_url="https://rebind.acme.example")
    assert res["ok"] is False
    assert "disallowed" in res["error"].lower()

    public_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    with (
        patch("socket.getaddrinfo", return_value=public_info),
        patch(
            "urllib.request.OpenerDirector.open",
            return_value=_FakeHTTPResponse(
                json.dumps({"conversations": [{"id": "c1", "state": "open"}]}).encode("utf-8")
            ),
        ),
    ):
        live = tools.greetwell_list_conversations(greetwell_url="https://greetwell.acme.example")
    assert live["ok"] is True
    assert live["source"] == "live"
    assert live["count"] == 1

    # Reject CR/LF/NUL control characters in GREETWELL_API_TOKEN fail-closed
    with (
        patch("socket.getaddrinfo", return_value=public_info),
        patch.dict(os.environ, {"GREETWELL_API_TOKEN": "bad_tok\r\nX-Injected: 1"}),
    ):
        bad_tok = tools.greetwell_list_conversations(
            greetwell_url="https://support.acme.example"
        )
    assert bad_tok["ok"] is False
    assert "control characters" in bad_tok["error"]
