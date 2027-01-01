"""Unit tests for awpack/packs/gidora."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import stat
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_gidora_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_gidora_validates_first_party_and_registers_all_4_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "gidora_list_issues",
        "gidora_issue_draft",
        "gidora_verify_webhook_signature",
        "gidora_quadlet_render",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_gidora_issue_draft_decision_card_gate_and_list(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "gidora.json"

    bad = tools.gidora_issue_draft(summary="x", ledger_path=str(ledger))
    assert bad["ok"] is False

    bad_status = tools.gidora_issue_draft(
        summary="Valid title",
        status="bogus",
        ledger_path=str(ledger),
    )
    assert bad_status["ok"] is False

    pending = tools.gidora_issue_draft(
        summary="Configure Caddy TLS for ZeroAuthy PKCE",
        project_key="ENG",
        priority="high",
        issue_type="story",
        assignee="dev_user",
        sprint="Sprint-14",
        labels=["oidc", "tls"],
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending_approval"
    assert pending["requires_decision_card"] is True
    assert pending["mutated"] is False
    assert pending["issue_key"] == "ENG-1"
    assert stat.S_IMODE(os.stat(ledger).st_mode) == 0o600

    created = tools.gidora_issue_draft(
        summary="Configure Caddy TLS for ZeroAuthy PKCE",
        project_key="ENG",
        issue_key=pending["issue_key"],
        priority="high",
        issue_type="story",
        assignee="dev_user",
        sprint="Sprint-14",
        labels=["oidc", "tls"],
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert created["ok"] is True
    assert created["status"] == "created"
    assert created["mutated"] is True
    assert created["issue"]["issue_key"] == "ENG-1"

    listed = tools.gidora_list_issues(
        project_key="ENG",
        priority="high",
        query="Caddy",
        ledger_path=str(ledger),
    )
    assert listed["ok"] is True
    assert listed["count"] == 1
    assert listed["issues"][0]["issue_key"] == "ENG-1"


def test_gidora_verify_webhook_signature_constant_time_no_secret_leak():
    tools = _load_tools()
    secret = "gidora-super-secret-hmac-key-2026"
    raw = json.dumps(
        {
            "event_id": "evt_100",
            "event_type": "issue.updated",
            "issue_key": "ENG-42",
            "summary": "Fix webhook replay guard",
            "status": "done",
        }
    )
    digest = hmac.new(secret.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
    valid_sig = f"sha256={digest}"

    ok = tools.gidora_verify_webhook_signature(raw, valid_sig, webhook_secret=secret)
    assert ok["ok"] is True
    assert ok["verified"] is True
    assert ok["event"]["issue_key"] == "ENG-42"
    assert secret not in json.dumps(ok)

    tampered = tools.gidora_verify_webhook_signature(raw + " ", valid_sig, webhook_secret=secret)
    assert tampered["ok"] is True
    assert tampered["verified"] is False
    assert secret not in json.dumps(tampered)
    assert digest not in json.dumps(tampered)

    missing_sec = tools.gidora_verify_webhook_signature(
        raw,
        valid_sig,
        webhook_secret="",
        env_var="NONEXISTENT_GIDORA_SECRET_VAR",
    )
    assert missing_sec["ok"] is False
    assert missing_sec["verified"] is False


def test_gidora_quadlet_render_zero_secrets_and_oidc_callback():
    tools = _load_tools()
    res = tools.gidora_quadlet_render(
        hostname="gidora.acme.example",
        oidc_issuer="https://acme.auth.example.com",
        oidc_client_id="gidora-prod",
    )
    assert res["ok"] is True
    assert res["oidc_callback_url"] == "https://gidora.acme.example/rest/gidora/1/oidc/callback"
    assert res["oidc_settings"]["issuer"] == "https://acme.auth.example.com/"
    assert "aither-gidora.container" in res["units"]
    assert "aither-gidora.env.example" in res["units"]
    assert "zeroauthy-oidc.json" in res["units"]
    assert "tunnel-routes.snippet.yaml" in res["units"]
    assert "sha256-4c819953a3aef65f2ffcd8b9b8f7db86c7bb75e28e2d7cb5575233232281fc5e" in (
        res["units"]["aither-gidora.container"]
    )
    assert "<SET_FROM_SECRET_STORE>" in res["units"]["aither-gidora.env.example"]

    bad_issuer = tools.gidora_quadlet_render(oidc_issuer="http://insecure.local")
    assert bad_issuer["ok"] is False
