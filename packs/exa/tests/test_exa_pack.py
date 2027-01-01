"""Unit tests for awpack/packs/exa (offline, zero network calls)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load_pack():
    init_path = Path(__file__).resolve().parents[1] / "__init__.py"
    spec = importlib.util.spec_from_file_location("awpack_exa_pkg", init_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


PACK = _load_pack()


class _FakeRuns:
    def __init__(self):
        self.created = []
        self.polled = []
        self.cancelled = []
        self.events = SimpleNamespace(list=lambda rid, limit=50: {"data": [{"id": "evt_1"}], "has_more": False})

    def create(self, **kwargs):
        self.created.append(kwargs)
        return SimpleNamespace(id="agent_run_test01", status="running", effort=kwargs["effort"])

    def poll_until_finished(self, rid, poll_interval=4000):
        self.polled.append((rid, poll_interval))
        return SimpleNamespace(
            id=rid,
            status="completed",
            effort="auto",
            stop_reason="schema_satisfied",
            cost_dollars=0.12,
            output={"text": "Grounded report", "structured": {"items": ["a"]}, "grounding": [{"field": "items"}]},
        )

    def get(self, rid):
        if rid == "agent_run_fail01":
            return SimpleNamespace(id=rid, status="failed", effort="auto", error="upstream failure")
        return SimpleNamespace(
            id=rid,
            status="completed",
            effort="auto",
            output={"text": "Done", "structured": None, "grounding": []},
        )

    def cancel(self, rid):
        self.cancelled.append(rid)
        return SimpleNamespace(id=rid, status="cancelled", effort="auto")


class _FakeExa:
    def __init__(self):
        self.search_calls = []
        self.contents_calls = []
        self.agent = SimpleNamespace(runs=_FakeRuns())

    def search(self, query, **kwargs):
        self.search_calls.append((query, kwargs))
        return {
            "request_id": "req_1",
            "results": [{"title": "Exa Docs", "url": "https://exa.ai/docs", "highlights": ["Semantic search"]}],
        }

    def get_contents(self, urls, **kwargs):
        self.contents_calls.append((urls, kwargs))
        return {
            "request_id": "req_2",
            "results": [{"url": urls[0], "text": "Page body"}],
            "statuses": [
                {"id": urls[0], "status": "success", "source": "crawled"},
                {"id": "https://missing.example/404", "status": "error", "error": {"tag": "CRAWL_NOT_FOUND"}},
            ],
        }


def test_web_search_sends_minimal_request_with_objective():
    fake = _FakeExa()
    res = PACK.exa_web_search(
        query="openaw mcp server",
        objective="Find the official openAW MCP docs and list the endpoint path.",
        _client=fake,
    )
    assert res["ok"] is True
    assert res["total_results"] == 1
    q, kwargs = fake.search_calls[0]
    assert q == "openaw mcp server"
    assert kwargs == {
        "type": "auto",
        "objective": "Find the official openAW MCP docs and list the endpoint path.",
        "contents": {"highlights": True},
    }


def test_web_search_requires_objective_and_guards_lite():
    fake = _FakeExa()
    assert PACK.exa_web_search(query="test", objective="", _client=fake)["ok"] is False
    assert (
        PACK.exa_web_search(
            query="test",
            objective="extract",
            search_type="lite",
            output_schema={"type": "object"},
            _client=fake,
        )["ok"]
        is False
    )


def test_get_contents_annotates_statuses_and_tracks_live_crawl():
    fake = _FakeExa()
    res = PACK.exa_get_contents(
        urls=["https://exa.ai/docs", "https://missing.example/404"],
        max_age_hours=0,
        _client=fake,
    )
    assert res["ok"] is True
    assert res["failed_count"] == 1
    assert res["verified_live_urls"] == ["https://exa.ai/docs"]
    err_status = [s for s in res["statuses"] if s["status"] == "error"][0]
    assert "search for another URL" in err_status["guidance"]
    urls, kwargs = fake.contents_calls[0]
    assert kwargs == {"text": True, "max_age_hours": 0}


def test_deep_research_budget_rules_and_terminal_status():
    fake = _FakeExa()
    bad = PACK.exa_deep_research_start(
        query="list labs",
        effort="high",
        max_cost_dollars=5,
        _client=fake,
    )
    assert bad["ok"] is False

    done = PACK.exa_deep_research_start(
        query="research openaw",
        effort="auto",
        max_cost_dollars=3,
        wait=True,
        _client=fake,
    )
    assert done["ok"] is True
    assert done["status"] == "completed"
    assert done["output"]["text"] == "Grounded report"
    assert done["output"]["grounding"] == [{"field": "items"}]

    failed = PACK.exa_deep_research_status("agent_run_fail01", _client=fake)
    assert failed["ok"] is False
    assert "output" not in failed
    assert "upstream failure" in failed["error"]


def test_register_registers_all_six_tools():
    seen = []

    class _Reg:
        def register(self, fn, **kwargs):
            seen.append(kwargs["name"])

    count = PACK.register(_Reg())
    assert count == 6
    assert set(seen) == set(PACK.TOOL_NAMES)


def test_byok_vault_resolution_and_masked_hint(tmp_path, monkeypatch):
    import json

    monkeypatch.delenv("EXA_API_KEY", raising=False)
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    vault = tmp_path / "provider_keys.json"
    vault.write_text(json.dumps({"exa": "exa_sk_local_byok_vault_key_5678"}), encoding="utf-8")

    st = PACK.exa_status()
    assert st["configured"] is True
    assert st["key_source"] == "byok_vault"
    assert st["key_hint"] == "****5678"
    assert st["byok_supported"] is True
    assert "exa_sk_local_byok_vault_key_5678" not in json.dumps(st)
