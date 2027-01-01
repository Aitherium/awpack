"""Unit tests for awpack/packs/sophidora."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import urllib.error
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_sophidora_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeHTTPResponse(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def test_sophidora_validates_first_party_and_registers_all_7_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "sophidora_list_pages",
        "sophidora_page_draft",
        "sophidora_list_spaces",
        "sophidora_search_articles",
        "sophidora_get_article",
        "sophidora_article_upsert",
        "sophidora_quadlet_render",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_sophidora_article_upsert_decision_card_gate_search_and_get(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "sophidora.json"

    bad_title = tools.sophidora_article_upsert(title="x", ledger_path=str(ledger))
    assert bad_title["ok"] is False

    bad_id = tools.sophidora_get_article(page_id="../secret", ledger_path=str(ledger))
    assert bad_id["ok"] is False

    spaces = tools.sophidora_list_spaces(ledger_path=str(ledger))
    assert spaces["ok"] is True
    assert spaces["count"] >= 2

    pending = tools.sophidora_article_upsert(
        title="Postgres 18 Failover Runbook",
        space_id="OPS",
        storage_html="<p>Step 1: Verify pg_isready on replica.</p>",
        labels=["postgres", "runbook"],
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending_approval"
    assert pending["requires_decision_card"] is True
    assert pending["mutated"] is False
    assert stat.S_IMODE(os.stat(ledger).st_mode) == 0o600

    created = tools.sophidora_article_upsert(
        title="Postgres 18 Failover Runbook",
        space_id="OPS",
        storage_html="<p>Step 1: Verify pg_isready on replica.</p>",
        labels=["postgres", "runbook"],
        approved=True,
        decision_card_id=pending["card_id"],
        ledger_path=str(ledger),
    )
    assert created["ok"] is True
    assert created["status"] == "created"
    assert created["mutated"] is True
    page_id = created["article"]["page_id"]

    updated = tools.sophidora_article_upsert(
        title="Postgres 18 Failover Runbook (v2)",
        space_id="OPS",
        page_id=page_id,
        storage_html="<p>Step 1: Verify pg_isready. Step 2: Promote replica.</p>",
        labels=["postgres", "runbook"],
        approved=True,
        decision_card_id="dc_sophidora_upd_1",
        ledger_path=str(ledger),
    )
    assert updated["ok"] is True
    assert updated["status"] == "updated"
    assert updated["article"]["version"] == 2

    found = tools.sophidora_search_articles(
        query="failover replica",
        space_id="OPS",
        ledger_path=str(ledger),
    )
    assert found["ok"] is True
    assert found["count"] == 1
    assert found["articles"][0]["page_id"] == page_id

    fetched = tools.sophidora_get_article(page_id=page_id, ledger_path=str(ledger))
    assert fetched["ok"] is True
    assert fetched["article"]["title"] == "Postgres 18 Failover Runbook (v2)"


def test_sophidora_live_search_fallback_and_rest_v1_compat():
    tools = _load_tools()

    bad_http = tools.sophidora_list_spaces(sophidora_url="http://sophidora.local")
    assert bad_http["ok"] is False

    bad_creds = tools.sophidora_list_spaces(sophidora_url="https://user:pass@sophidora.example.com")
    assert bad_creds["ok"] is False

    bad_meta = tools.sophidora_list_spaces(sophidora_url="https://169.254.169.254")
    assert bad_meta["ok"] is False

    seen_urls: list[str] = []

    def _fake_open_404_then_pages(self, req, timeout=5.0):
        seen_urls.append(req.full_url)
        if "/api/sophidora/1/search" in req.full_url:
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, io.BytesIO(b"{}"))
        return _FakeHTTPResponse(
            json.dumps(
                {
                    "results": [
                        {
                            "id": "pg-101",
                            "title": "ZeroAuthy OIDC Runbook",
                            "spaceId": "OPS",
                            "version": {"createdAt": "2026-12-28T00:00:00Z"},
                            "_links": {"webui": "/spaces/OPS/pages/pg-101"},
                        },
                        {
                            "id": "pg-102",
                            "title": "Unrelated Catering Menu",
                            "spaceId": "OPS",
                            "version": {"createdAt": "2026-12-28T00:00:00Z"},
                            "_links": {"webui": "/spaces/OPS/pages/pg-102"},
                        },
                    ]
                }
            ).encode("utf-8")
        )

    with patch("urllib.request.OpenerDirector.open", _fake_open_404_then_pages):
        res = tools.sophidora_search_articles(
            query="ZeroAuthy OIDC",
            space_id="OPS",
            sophidora_url="https://sophidora.acme.example",
        )
    assert res["ok"] is True
    assert res["source"] == "live_fallback"
    assert res["count"] == 1
    assert res["articles"][0]["page_id"] == "pg-101"
    assert res["articles"][0]["url"] == "https://sophidora.acme.example/spaces/OPS/pages/pg-101"
    assert any("/api/sophidora/1/search" in u for u in seen_urls)
    assert any("/wiki/api/v2/pages" in u for u in seen_urls)

    # Also verify rest_v1 (/rest/api/content) compat mode
    rest_urls: list[str] = []

    def _fake_rest_v1(self, req, timeout=5.0):
        rest_urls.append(req.full_url)
        return _FakeHTTPResponse(
            json.dumps(
                {
                    "results": [
                        {
                            "id": "42",
                            "title": "Service Desk Escalation",
                            "space": {"key": "OPS"},
                            "_links": {"webui": "/pages/42"},
                        }
                    ]
                }
            ).encode("utf-8")
        )

    with patch("urllib.request.OpenerDirector.open", _fake_rest_v1):
        v1 = tools.sophidora_search_articles(
            query="Escalation",
            space_id="OPS",
            api_compat="rest_v1",
            sophidora_url="https://sophidora.acme.example",
        )
    assert v1["ok"] is True
    assert v1["count"] == 1
    assert any("/rest/api/content?" in u for u in rest_urls)


def test_sophidora_quadlet_render_zero_secrets_and_oidc_callback():
    tools = _load_tools()
    res = tools.sophidora_quadlet_render(
        hostname="sophidora.acme.example",
        oidc_issuer="https://acme.auth.example.com",
        oidc_client_id="sophidora-prod",
    )
    assert res["ok"] is True
    assert res["oidc_callback_url"] == "https://sophidora.acme.example/api/sophidora/1/oidc/callback"
    assert res["oidc_settings"]["issuer"] == "https://acme.auth.example.com/"
    assert "aither-sophidora.container" in res["units"]
    assert "aither-sophidora.env.example" in res["units"]
    assert "zeroauthy-oidc.json" in res["units"]
    assert "tunnel-routes.snippet.yaml" in res["units"]
    assert "ReadOnly=true" in res["units"]["aither-sophidora.container"]
    assert "<SET_FROM_SECRET_STORE>" in res["units"]["aither-sophidora.env.example"]

    bad_issuer = tools.sophidora_quadlet_render(oidc_issuer="http://insecure.local")
    assert bad_issuer["ok"] is False
