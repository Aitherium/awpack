"""Unit tests for awpack/packs/secure-mcp."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_secure_mcp_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_secure_mcp_validates_and_registers_all_4_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "secure_mcp_plan",
        "secure_mcp_allowlist_check",
        "secure_mcp_seal_verify",
        "secure_mcp_client_config",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_secure_mcp_plan_allowlist_seal_and_client_config(tmp_path):
    tools = _load_tools()
    plan = tools.secure_mcp_plan(
        data_dirs=[str(tmp_path)],
        packs=["aither-brain-mcp"],
        expose_mode="a30.services",
    )
    assert plan["ok"] is True
    assert len(plan["steps"]) == 6

    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"allow": ["idp.aitherium.com", "*.a30.run"]}), encoding="utf-8")
    chk = tools.secure_mcp_allowlist_check(
        ["idp.aitherium.com", "iris.a30.run", "evil.example.com"],
        policy_file=str(policy),
    )
    assert chk["ok"] is True
    assert chk["all_allowed"] is False
    verdict_map = {v["host"]: v["allowed"] for v in chk["verdicts"]}
    assert verdict_map == {
        "idp.aitherium.com": True,
        "iris.a30.run": True,
        "evil.example.com": False,
    }

    # Missing awseal.json MUST return exit_code=2 (never ok=True)
    seal = tools.secure_mcp_seal_verify(str(tmp_path))
    assert seal["ok"] is False
    assert seal["exit_code"] == 2
    assert seal["verdict"] == "missing_seal"

    cfg = tools.secure_mcp_client_config("https://my.a30.services/mcp", "my-mcp")
    assert cfg["ok"] is True
    assert cfg["mcp_json"]["mcpServers"]["my-mcp"]["url"] == "https://my.a30.services/mcp"
