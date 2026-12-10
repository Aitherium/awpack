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


def test_pack_registers_all_four_tools():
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
