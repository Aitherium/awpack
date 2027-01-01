"""Unit and security tests for awpack/packs/whisperwell."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import urllib.error
import urllib.request
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_whisperwell_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_whisperwell_validates_first_party_and_registers_all_6_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "whisperwell_list_streams",
        "whisperwell_read_messages",
        "whisperwell_send_message",
        "whisperwell_broadcast",
        "whisperwell_create_stream",
        "whisperwell_quadlet_render",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_ssrf_and_url_validation_blocks_private_and_metadata_hosts():
    tools = _load_tools()
    blocked_urls = [
        "http://chat.example.com",
        "https://user:pass@chat.example.com",
        "https://127.0.0.1",
        "https://localhost/api",
        "https://10.0.0.5",
        "https://172.16.4.1",
        "https://192.168.1.10",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1",
        "https://100.100.100.200",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://metadata.google.internal",
        "https://metadata.goog",
        "https://instance-data",
        "https://2130706433",
        "https://0x7f000001",
        "https://internal.service.local",
    ]
    for bad in blocked_urls:
        ok, _, err = tools._validate_base_url(bad)
        assert ok is False, f"Expected SSRF block for {bad}, got ok=True"
        assert err

    ok, clean, err = tools._validate_base_url("https://whisperwell.example.com/")
    assert ok is True and clean == "https://whisperwell.example.com" and err == ""


def test_no_redirect_and_2mib_body_cap_enforced(monkeypatch):
    tools = _load_tools()

    # 1. Verify _NoRedirect refuses 3xx redirects
    handler = tools._NoRedirect()
    req = urllib.request.Request("https://whisperwell.example.com/api/v1/messages")
    try:
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
        raise AssertionError("Expected HTTPError on redirect")
    except urllib.error.HTTPError as exc:
        assert exc.code == 302
        assert "Redirects are disabled" in str(exc.reason)

    # 2. Verify 2 MiB body cap fails closed without parsing oversized payloads
    class _BigResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, n=-1):
            return b"x" * (tools.MAX_RESPONSE_BYTES + 1 if n < 0 else n)

    class _FakeOpener:
        def open(self, _req, timeout=8.0):
            return _BigResp()

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _FakeOpener())
    res = tools.whisperwell_read_messages(server_url="https://whisperwell.example.com")
    assert res["ok"] is False
    assert "2 MiB" in res["error"]

    # 3. Verify live JSON happy path + secret redaction on error
    class _OkResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _n=-1):
            return json.dumps({"result": "success", "subscriptions": [{"name": "ops"}]}).encode()

    class _OkOpener:
        def open(self, _req, timeout=8.0):
            return _OkResp()

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _OkOpener())
    live = tools.whisperwell_list_streams(
        server_url="https://whisperwell.example.com",
        email="bot@example.com",
        api_key="super-secret-key",
    )
    assert live["ok"] is True
    assert live["source"] == "live"
    assert live["streams"][0]["name"] == "ops"

    # Error path must never leak api_key
    class _ErrOpener:
        def open(self, _req, timeout=8.0):
            raise urllib.error.HTTPError(
                "https://whisperwell.example.com/api/v1/messages",
                401,
                "Unauthorized super-secret-key",
                {},
                io.BytesIO(b"Bearer super-secret-key"),
            )

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _ErrOpener())
    err_res = tools.whisperwell_read_messages(
        server_url="https://whisperwell.example.com",
        api_key="super-secret-key",
    )
    assert err_res["ok"] is False
    assert "super-secret-key" not in json.dumps(err_res)


def test_decision_card_gates_ledger_0600_and_crud(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "whisperwell.json"

    # Unapproved send -> pending Decision Card (0600 ledger, mutated=False)
    pending = tools.whisperwell_send_message(
        to="ops",
        topic="INC-42",
        content="Escalating INC-42 with GID-7",
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending_approval"
    assert pending["requires_decision_card"] is True
    assert pending["mutated"] is False
    assert stat.S_IMODE(os.stat(ledger).st_mode) == 0o600

    # Approved send -> writes message
    sent = tools.whisperwell_send_message(
        to="ops",
        topic="INC-42",
        content="Escalating INC-42 with GID-7",
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert sent["ok"] is True
    assert sent["mutated"] is True
    assert sent["message"]["stream"] == "ops"

    # Read & search messages + list streams with topics
    msgs = tools.whisperwell_read_messages(
        stream="ops", query="INC-42", ledger_path=str(ledger)
    )
    assert msgs["ok"] is True and msgs["count"] == 1
    streams = tools.whisperwell_list_streams(
        stream_id=2, include_topics=True, ledger_path=str(ledger)
    )
    assert streams["ok"] is True
    assert any(t["name"] == "INC-42" for t in streams["topics"])

    # Create stream behind Decision Card gate
    st_pending = tools.whisperwell_create_stream(
        name="soc-alerts", description="SOC alerts", ledger_path=str(ledger)
    )
    assert st_pending["status"] == "pending_approval"
    st_ok = tools.whisperwell_create_stream(
        name="soc-alerts",
        description="SOC alerts",
        approved=True,
        decision_card_id=st_pending["card_id"],
        ledger_path=str(ledger),
    )
    assert st_ok["ok"] is True and st_ok["status"] == "created"

    # Broadcast behind Decision Card gate
    b_pending = tools.whisperwell_broadcast(
        streams=["ops", "soc-alerts"],
        topic="Release",
        content="Deployment live for GID-12",
        ledger_path=str(ledger),
    )
    assert b_pending["status"] == "pending_approval"
    b_ok = tools.whisperwell_broadcast(
        streams=["ops", "soc-alerts"],
        topic="Release",
        content="Deployment live for GID-12",
        approved=True,
        decision_card_id=b_pending["card_id"],
        ledger_path=str(ledger),
    )
    assert b_ok["ok"] is True and b_ok["count"] == 2


def test_quadlet_render_zero_secrets():
    tools = _load_tools()
    res = tools.whisperwell_quadlet_render(
        hostname="whisperwell.acme.example",
        oidc_issuer="https://zeroauthy.acme.example",
        oidc_client_id="whisperwell-prod",
    )
    assert res["ok"] is True
    assert res["oidc_callback_url"] == (
        "https://whisperwell.acme.example/auth/oidc/zeroauthy/callback"
    )
    assert res["oidc_settings"]["mobile_scheme"] == "whisperwell://"
    assert "<SET_FROM_SECRET_STORE>" in res["units"]["aither-whisperwell.env.example"]

    bad = tools.whisperwell_quadlet_render(oidc_issuer="http://insecure.local")
    assert bad["ok"] is False
