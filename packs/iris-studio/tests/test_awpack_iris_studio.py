"""Unit tests for awpack/packs/iris-studio."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_iris_studio_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_awpack_iris_studio_validates_and_registers_all_7_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "iris_studio_engines",
        "iris_studio_generate_art",
        "iris_studio_generate_music",
        "iris_studio_generate_music_video",
        "iris_studio_job_status",
        "iris_studio_list_jobs",
        "iris_studio_mcp_config",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_awpack_iris_studio_tool_calls():
    tools = _load_tools()
    with patch.object(
        tools,
        "_http_json",
        return_value=(200, {"ok": True, "engines": {"art": {"ready": True}}}),
    ):
        res = tools.iris_studio_engines(base_url="https://iris.a30.run")
        assert res["ok"] is True

    with patch.object(tools, "_http_json", return_value=(202, {"ok": True, "job_id": "art_01"})):
        art = tools.iris_studio_generate_art("neon lotus", base_url="https://iris.a30.run")
        assert art["ok"] is True

    with patch.object(tools, "_http_json", return_value=(202, {"ok": True, "job_id": "mus_01"})):
        mus = tools.iris_studio_generate_music("ambient cello", base_url="https://iris.a30.run")
        assert mus["ok"] is True

    with patch.object(tools, "_http_json", return_value=(202, {"ok": True, "job_id": "mv_01"})):
        mv = tools.iris_studio_generate_music_video(
            "synth beat",
            "starlit ocean",
            base_url="https://iris.a30.run",
        )
        assert mv["ok"] is True

    with patch.object(
        tools, "_http_json", return_value=(200, {"id": "mv_01", "status": "completed"})
    ):
        st = tools.iris_studio_job_status("mv_01", base_url="https://iris.a30.run")
        assert st["ok"] is True

    with patch.object(tools, "_http_json", return_value=(200, {"jobs": []})):
        lst = tools.iris_studio_list_jobs(base_url="https://iris.a30.run")
        assert lst["ok"] is True

    cfg = tools.iris_studio_mcp_config()
    assert cfg["ok"] is True
    servers = cfg["mcp_json"]["mcpServers"]
    assert servers["iris-studio"]["url"] == "https://iris.a30.run/mcp"
    assert servers["aither-studio-pair"]["url"] == "https://pair.aitherium.com/mcp"
