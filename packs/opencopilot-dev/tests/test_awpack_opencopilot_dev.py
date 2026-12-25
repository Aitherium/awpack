"""Unit tests for awpack/packs/opencopilot-dev."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_opencopilot_dev_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_opencopilot_dev_validates_and_registers_all_4_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "opencopilot_doctor",
        "opencopilot_preset_show",
        "opencopilot_mcp_config",
        "opencopilot_byok_check",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_opencopilot_byok_check_never_echoes_secret(tmp_path, monkeypatch):
    tools = _load_tools()
    fake_secret = "fake-unit-test-token-value-998877"
    monkeypatch.setenv("ANTHROPIC_API_KEY", fake_secret)
    keys_path = tmp_path / "provider_keys.json"
    keys_path.write_text(json.dumps({"openai": "fake-openai-value-1122"}), encoding="utf-8")
    os.chmod(keys_path, 0o600)

    res = tools.opencopilot_byok_check(keys_file=str(keys_path))
    assert res["ok"] is True
    assert "anthropic" in res["configured_providers"]
    assert "openai" in res["configured_providers"]
    assert res["keys_file_permissions_strict"] is True
    dumped = json.dumps(res)
    assert fake_secret not in dumped
    assert "fake-openai-value-1122" not in dumped


def test_opencopilot_preset_doctor_and_mcp_config():
    tools = _load_tools()
    with patch.object(tools, "_probe_json", return_value={"ok": False, "status": 0}):
        preset = tools.opencopilot_preset_show("byok-starter")
        assert preset["ok"] is True
        assert preset["preset"]["require_local_gpu"] is False
        doc = tools.opencopilot_doctor()
        assert "recommended_preset" in doc
        qs = "\n".join(doc["quickstart_commands"])
        assert "pip install awdk openaw-copilot" in qs
        assert "aither-adk" not in qs
        assert "awsh-tui" in qs
        assert "adk pack install opencopilot-dev && adk pack enable opencopilot-dev" in qs
        assert "adk harness ensure && awsh" in qs
        assert "adk harness up" not in qs

    cfg = tools.opencopilot_mcp_config()
    assert cfg["ok"] is True
    assert "adk pack install opencopilot-dev && adk pack enable opencopilot-dev" in cfg["cli_setup"]
    servers = cfg["mcp_json"]["mcpServers"]
    assert servers["opencopilot"]["url"] == "https://opencopilot.dev/mcp"
    assert servers["aitherium"]["url"] == "https://mcp.aitherium.com/mcp"
    assert servers["iris-studio"]["url"] == "https://iris.a30.run/mcp"
