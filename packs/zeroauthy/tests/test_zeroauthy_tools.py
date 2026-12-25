"""Unit tests for awpack/packs/zeroauthy."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_zeroauthy_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_zeroauthy_pack_validates_and_registers_all_3_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "zeroauthy_oidc_discovery",
        "zeroauthy_health_check",
        "zeroauthy_space_binding_template",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_zeroauthy_oidc_discovery_validates_https_and_parses_endpoints():
    tools = _load_tools()

    bad = tools.zeroauthy_oidc_discovery(issuer="http://zeroauthy.aitherium.com")
    assert bad["ok"] is False
    assert "https://" in bad["error"]

    creds = tools.zeroauthy_oidc_discovery(issuer="https://admin:secret@zeroauthy.aitherium.com")
    assert creds["ok"] is False
    assert "credentials" in creds["error"]

    fake_doc = {
        "issuer": "https://zeroauthy.aitherium.com/",
        "authorization_endpoint": "https://zeroauthy.aitherium.com/authorize",
        "token_endpoint": "https://zeroauthy.aitherium.com/oauth/token",
        "userinfo_endpoint": "https://zeroauthy.aitherium.com/userinfo",
        "jwks_uri": "https://zeroauthy.aitherium.com/.well-known/jwks.json",
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email"],
    }
    with patch.object(tools, "_http_get_json", return_value=(200, fake_doc, "")):
        res = tools.zeroauthy_oidc_discovery("https://zeroauthy.aitherium.com")

    assert res["ok"] is True
    assert res["issuer"] == "https://zeroauthy.aitherium.com"
    assert res["authorization_endpoint"] == "https://zeroauthy.aitherium.com/authorize"
    assert res["token_endpoint"] == "https://zeroauthy.aitherium.com/oauth/token"
    assert res["userinfo_endpoint"] == "https://zeroauthy.aitherium.com/userinfo"
    assert res["pkce_s256_supported"] is True

    # Rejects discovery response containing insecure http:// endpoint
    bad_doc = dict(fake_doc, token_endpoint="http://zeroauthy.aitherium.com/oauth/token")
    with patch.object(tools, "_http_get_json", return_value=(200, bad_doc, "")):
        bad_ep = tools.zeroauthy_oidc_discovery("https://zeroauthy.aitherium.com")
    assert bad_ep["ok"] is False
    assert "https://" in bad_ep["error"]


def test_zeroauthy_health_check_reports_healthy_and_local_status():
    tools = _load_tools()

    def fake_probe(url: str, timeout_s: float = 3.0) -> int:
        if "127.0.0.1:8443" in url:
            return 200
        if url.endswith("/admin/"):
            return 200
        if url.endswith("/.well-known/openid-configuration"):
            return 200
        return 404

    with patch.object(tools, "_http_probe_status", side_effect=fake_probe):
        res = tools.zeroauthy_health_check(
            base_url="https://zeroauthy.aitherium.com",
            local_url="https://127.0.0.1:8443",
        )

    assert res["ok"] is True
    assert res["healthy"] is True
    assert res["discovery_status"] == 200
    assert res["admin_status"] == 200
    assert res["local_status"] == 200

    # Rejects insecure http:// base_url
    bad = tools.zeroauthy_health_check(base_url="http://zeroauthy.local")
    assert bad["ok"] is False


def test_zeroauthy_space_binding_template_validates_roles_and_outputs_clean_payload():
    tools = _load_tools()

    default_tpl = tools.zeroauthy_space_binding_template("acme-ops")
    assert default_tpl["ok"] is True
    assert default_tpl["endpoint"] == "/api/projects/acme-ops/integrations/zeroauthy"
    assert default_tpl["method"] == "PUT"
    assert default_tpl["required_space_role"] == "owner"
    assert default_tpl["payload"]["issuer"] == "https://zeroauthy.aitherium.com"
    assert default_tpl["payload"]["role_map"]["acme-ops-leads"] == "lead"

    lead_only_tpl = tools.zeroauthy_space_binding_template(
        "acme-ops",
        client_id="openaw-acme",
        role_claim="groups",
        role_map={"acme-devs": "contributor", "acme-leads": "lead"},
        auto_provision=False,
    )
    assert lead_only_tpl["ok"] is True
    assert lead_only_tpl["required_space_role"] == "lead"
    assert lead_only_tpl["payload"]["auto_provision"] is False
    assert "secret" not in str(lead_only_tpl).lower()

    bad_role = tools.zeroauthy_space_binding_template(
        "acme-ops",
        role_map={"admins": "superadmin"},
    )
    assert bad_role["ok"] is False
    assert "Invalid Space role" in bad_role["error"]

    bad_slug = tools.zeroauthy_space_binding_template("../etc/passwd")
    assert bad_slug["ok"] is False
