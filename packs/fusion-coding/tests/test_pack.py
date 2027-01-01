"""Unit & live tests for the fusion-coding first-party tool pack."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_pack():
    from importlib import util

    spec = util.spec_from_file_location("fusion_coding_pack_test", PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_pack_registers_all_seven_tools():
    mod = _load_pack()
    registered = []

    class _Reg:
        def register(self, fn):
            registered.append(fn.__name__)

    count = mod.register(_Reg())
    assert count == 7
    assert sorted(registered) == [
        "fusion_coding_autoscale",
        "fusion_coding_awzeal_status",
        "fusion_coding_deliver",
        "fusion_coding_policy",
        "fusion_coding_run",
        "fusion_coding_subworld",
        "fusion_coding_usage",
    ]


def test_fusion_coding_run_and_policy_mocked():
    mod = _load_pack()
    calls = []

    async def _fake_req(method, path, **kwargs):
        calls.append((method, path, kwargs))
        if path == "/v1/fusion/presets":
            return {"presets": [{"id": "balanced"}], "benchmarks": {}}
        if path == "/v1/fusion/policy":
            return {"ok": True, "policy": {"preset": "sovereign"}}
        if path == "/v1/fusion/usage":
            return {"runs": 1, "cost_usd": 0.0}
        if path == "/v1/fusion/run":
            return {"ok": True, "preset": "sovereign", "ignis_passed": True, "neurons_fired": ["grep"]}
        return {}

    with patch.object(mod._MOD, "_request_json", side_effect=_fake_req):
        res_run = json.loads(asyncio.run(mod.fusion_coding_run(
            task="Fix bug",
            workspace_dir="/tmp",
            preset="sovereign",
            tenant_id="tnt_test",
            workspace_id="ws_test",
        )))
        assert res_run["ok"] is True
        assert res_run["ignis_passed"] is True
        assert any(m == "PUT" and p == "/v1/fusion/policy" for m, p, _ in calls)
        run_call = [c for c in calls if c[1] == "/v1/fusion/run"][0]
        assert run_call[2]["json_body"]["mode"] == "code_edit"
        assert run_call[2]["json_body"]["enable_neurons"] is True
        assert run_call[2]["json_body"]["enable_mcts_checkpoints"] is True

        res_pol = json.loads(asyncio.run(mod.fusion_coding_policy(
            preset="", tenant_id="tnt_test", workspace_id="ws_test"
        )))
        assert res_pol["ok"] is True
        assert res_pol["action"] == "get"
        assert len(res_pol["presets"]) == 1

        res_use = json.loads(asyncio.run(mod.fusion_coding_usage(
            tenant_id="tnt_test", workspace_id="ws_test"
        )))
        assert res_use["ok"] is True
        assert res_use["runs"] == 1


def test_fusion_coding_deliver_delegates_to_openaw_business_pipeline():
    mod = _load_pack()
    fake_pipeline = AsyncMock(return_value=json.dumps({"ok": True, "deal_id": "opp_123", "stage": "Delivery Verified"}))
    with patch("adk.builtin_tools.openaw_business_pipeline", fake_pipeline):
        out = json.loads(asyncio.run(mod.fusion_coding_deliver(
            deal_id="opp_123",
            project_slug="acme-app",
            task="Ship landing page",
            workspace_dir="/tmp",
            preset="balanced",
        )))
    assert out["ok"] is True
    assert out["deal_id"] == "opp_123"
    fake_pipeline.assert_awaited_once()


def test_fusion_coding_awzeal_status_probes_live_lanes_and_v3_gguf():
    mod = _load_pack()
    probed_urls = []

    class _FakeResp:
        status_code = 200

        def __init__(self, url: str):
            self._url = url

        def json(self):
            return {"status": "ok", "url": self._url}

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str):
            probed_urls.append(url)
            return _FakeResp(url)

    with patch.object(mod._MOD.httpx, "AsyncClient", _FakeClient):
        out = json.loads(asyncio.run(mod.fusion_coding_awzeal_status()))

    assert out["ok"] is True
    assert out["default_model"] == "aitherzeal-35b"
    assert out["default_gguf"] == "AitherZeal-35B-v3-PTQ1_0-MoTE-body.gguf"
    assert "v2" not in out["default_gguf"]
    assert probed_urls == [
        "http://127.0.0.1:8126/health",
        "http://100.64.0.1:8124/health",
        "http://100.64.0.1:8131/health",
    ]
    assert all(":8098" not in u for u in probed_urls)
    assert out["lanes"]["awzeal_bonsai"]["status"] == "ok"


def test_fusion_coding_autoscale_and_subworld_pass_json_body():
    mod = _load_pack()
    requests = []

    class _FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self._payload

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def request(self, method, url, *, headers=None, json=None, params=None):
            requests.append((method, url, json, params))
            if url.endswith("/v1/fusion/autoscale") and method == "POST":
                return _FakeResp({"mode": json["mode"], "updated": True})
            if url.endswith("/v1/fusion/autoscale") and method == "GET":
                return _FakeResp({"mode": "self_hosted"})
            if url.endswith("/v1/fusion/subworld/provision"):
                return _FakeResp({"subworld_id": "sw_01", "preset": json["preset"]})
            return _FakeResp({})

    with patch.object(mod._MOD.httpx, "AsyncClient", _FakeClient):
        set_res = json.loads(asyncio.run(mod.fusion_coding_autoscale(
            action="set",
            mode="burst",
            tenant_id="tnt_a",
            workspace_id="ws_a",
        )))
        status_res = json.loads(asyncio.run(mod.fusion_coding_autoscale(
            action="status",
            tenant_id="tnt_a",
            workspace_id="ws_a",
        )))
        sw_res = json.loads(asyncio.run(mod.fusion_coding_subworld(
            tenant_id="tnt_a",
            workspace_id="ws_a",
            owner_email="ops@example.com",
            preset="sovereign",
        )))

    assert set_res["ok"] is True
    assert set_res["mode"] == "burst"
    assert status_res["ok"] is True
    assert status_res["mode"] == "self_hosted"
    assert sw_res["ok"] is True
    assert sw_res["subworld_id"] == "sw_01"
    assert requests[0][0] == "POST"
    assert requests[0][2] == {"tenant_id": "tnt_a", "workspace_id": "ws_a", "mode": "burst"}
    assert requests[1][0] == "GET"
    assert requests[1][3] == {"tenant_id": "tnt_a", "workspace_id": "ws_a"}
    assert requests[2][0] == "POST"
    assert requests[2][2] == {
        "tenant_id": "tnt_a",
        "workspace_id": "ws_a",
        "owner_email": "ops@example.com",
        "preset": "sovereign",
    }


def test_fusion_coding_tls_verify_never_returns_false(tmp_path, monkeypatch):
    mod = _load_pack()
    for env_key in ("AITHER_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "AITHER_LIBRARY"):
        monkeypatch.delenv(env_key, raising=False)

    verify_default = mod._MOD._client_verify("https://127.0.0.1:8150/v1/fusion/presets")
    assert verify_default is not False
    assert verify_default is True or isinstance(verify_default, str)

    ca_file = tmp_path / "ca-chain.pem"
    ca_file.write_text("placeholder-ca\n", encoding="utf-8")
    monkeypatch.setenv("AITHER_CA_BUNDLE", str(ca_file))
    assert mod._MOD._client_verify("https://127.0.0.1:8150/v1/fusion/presets") == str(ca_file)

