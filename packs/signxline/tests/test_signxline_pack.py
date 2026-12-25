"""Unit tests for awpack/packs/signxline."""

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
        "awpack_signxline_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_signxline_validates_and_registers_all_3_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "signx_envelope_draft",
        "signx_verify_webhook_signature",
        "signx_quadlet_render",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_signx_envelope_draft_decision_card_gate_and_0600_ledger(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "signx.json"

    # Reject invalid email & malformed sha256
    bad_email = tools.signx_envelope_draft(
        document_title="MSA",
        signer_name="Elena",
        signer_email="not-an-email",
        ledger_path=str(ledger),
    )
    assert bad_email["ok"] is False

    bad_hash = tools.signx_envelope_draft(
        document_title="MSA",
        signer_name="Elena",
        signer_email="elena@acme.example",
        sha256_digest="not-a-sha256",
        ledger_path=str(ledger),
    )
    assert bad_hash["ok"] is False

    # Fail-closed Decision Card gate before mutation
    digest = "a" * 64
    pending = tools.signx_envelope_draft(
        document_title="Acme 2026 MSA",
        signer_name="Elena Vance",
        signer_email="elena@acme.example",
        linked_deal_id="opp_acme_2026",
        sha256_digest=digest,
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending_approval"
    assert pending["requires_decision_card"] is True
    assert pending["mutated"] is False
    assert stat.S_IMODE(os.stat(ledger).st_mode) == 0o600

    # Approved draft persists cleanly
    created = tools.signx_envelope_draft(
        document_title="Acme 2026 MSA",
        signer_name="Elena Vance",
        signer_email="elena@acme.example",
        document_id=pending["document_id"],
        linked_deal_id="opp_acme_2026",
        sha256_digest=digest,
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert created["ok"] is True
    assert created["status"] == "created"
    assert created["mutated"] is True
    assert created["envelope"]["status"] == "draft"
    assert created["envelope"]["linked_deal_id"] == "opp_acme_2026"
    assert created["envelope"]["sha256_digest"] == digest

    # Updating same document_id updates cleanly
    updated = tools.signx_envelope_draft(
        document_title="Acme 2026 MSA (Rev 2)",
        signer_name="Elena Vance",
        signer_email="elena@acme.example",
        document_id=pending["document_id"],
        linked_deal_id="opp_acme_2026",
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert updated["ok"] is True
    assert updated["status"] == "updated"
    assert updated["envelope"]["document_title"] == "Acme 2026 MSA (Rev 2)"


def test_signx_verify_webhook_signature_wire_compatible_and_zero_secret_leak():
    tools = _load_tools()
    secret = "signx-sovereign-test-secret-2026"
    payload = json.dumps(
        {
            "event_id": "evt_signx_42",
            "event_type": "document.signed",
            "document_id": "doc_msa_42",
            "document_title": "Engagement Letter",
            "signer_email": "cfo@acme.example",
            "signer_name": "Jordan Lee",
            "signed_at": "2026-12-24T20:00:00Z",
            "sha256_digest": "f" * 64,
        }
    )
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()

    ok_res = tools.signx_verify_webhook_signature(payload, sig, webhook_secret=secret)
    assert ok_res["ok"] is True
    assert ok_res["verified"] is True
    assert ok_res["event"]["event_id"] == "evt_signx_42"
    assert ok_res["event"]["document_id"] == "doc_msa_42"
    assert ok_res["event"]["sha256_digest"] == "f" * 64
    assert secret not in json.dumps(ok_res), "Secret must never appear in tool output"

    # Tampered body rejected
    tampered = tools.signx_verify_webhook_signature(
        payload.replace("Jordan Lee", "Mallory"),
        sig,
        webhook_secret=secret,
    )
    assert tampered["verified"] is False
    assert secret not in json.dumps(tampered)

    # Missing prefix rejected
    no_prefix = tools.signx_verify_webhook_signature(
        payload,
        sig.removeprefix("sha256="),
        webhook_secret=secret,
    )
    assert no_prefix["verified"] is False

    # Missing secret fails closed
    no_secret = tools.signx_verify_webhook_signature(
        payload,
        sig,
        webhook_secret="",
        env_var="SIGNX_NONEXISTENT_ENV_VAR_FOR_TEST",
    )
    assert no_secret["ok"] is False
    assert no_secret["verified"] is False


def test_signx_quadlet_render_sovereign_bundle():
    tools = _load_tools()

    # Reject non-HTTPS issuer
    bad = tools.signx_quadlet_render(oidc_issuer="http://zeroauthy.local")
    assert bad["ok"] is False

    rendered = tools.signx_quadlet_render(
        hostname="signx.aitherium.com",
        listen_port=8380,
        oidc_issuer="https://zeroauthy.aitherium.com",
        oidc_client_id="sign-x-line",
    )
    assert rendered["ok"] is True
    assert rendered["hostname"] == "signx.aitherium.com"
    assert rendered["oidc_roles_claim"] == "https://doikayt.org/claims/roles"
    assert set(rendered["files"]) == {
        "aither-signxline.container",
        "aither-signxline.env.example",
        "zeroauthy-oidc.json",
        "tunnel-routes.snippet.yaml",
    }

    unit = rendered["units"]["aither-signxline.container"]
    assert "ContainerName=aither-signxline" in unit
    assert "Network=aither-network.network" in unit
    assert "SIGNX_OIDC_ISSUER=https://zeroauthy.aitherium.com" in unit
    assert "SIGNX_OIDC_ROLES_CLAIM=https://doikayt.org/claims/roles" in unit
    assert "Slice=aither.slice" in unit

    assert "PublishPort=127.0.0.1:8380:8380" in unit
    assert "PublishPort=10.89.2.1:8380:8380" not in unit

    oidc = json.loads(rendered["units"]["zeroauthy-oidc.json"])
    assert oidc["discovery_url"] == "https://zeroauthy.aitherium.com/.well-known/openid-configuration"
    assert oidc["redirect_uri"] == "https://signx.aitherium.com/auth/oidc/callback"
    assert oidc["roles_claim"] == "https://doikayt.org/claims/roles"
    assert oidc["client_secret"] == "<SET_FROM_SECRET_STORE>"

    tunnel = rendered["units"]["tunnel-routes.snippet.yaml"]
    assert 'hostname: "signx.aitherium.com"' in tunnel
    assert "http://127.0.0.1:8380" in tunnel
    assert "health_check: /health" in tunnel

    # Explicit tunnel_origin_host opt-in adds the second PublishPort and routes tunnel there
    opt_in = tools.signx_quadlet_render(
        hostname="signx.aitherium.com",
        listen_port=8380,
        oidc_issuer="https://zeroauthy.aitherium.com",
        oidc_client_id="sign-x-line",
        tunnel_origin_host="10.89.2.1",
    )
    assert "PublishPort=10.89.2.1:8380:8380" in opt_in["units"]["aither-signxline.container"]
    assert "http://10.89.2.1:8380" in opt_in["units"]["tunnel-routes.snippet.yaml"]
