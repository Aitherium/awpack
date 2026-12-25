"""Unit tests for awpack/packs/mode-iris-eusyra-studio."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_mode_iris_studio_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mode_iris_eusyra_studio_validates_and_registers_all_3_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "studio_mode_status",
        "studio_storyboard_plan",
        "studio_dj_choreo_cue",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_studio_mode_status_storyboard_and_dj_choreo():
    tools = _load_tools()
    with patch.object(
        tools, "_probe_engines", return_value={"ok": True, "status": 200, "body": {}}
    ):
        st = tools.studio_mode_status()
    assert st["ok"] is True
    assert st["missing_packs"] == []
    assert st["engines_reachable"] is True

    sb = tools.studio_storyboard_plan(
        title="Obsidian Horizon",
        music_prompt="melodic synthwave 120bpm",
        visual_theme="neon rain over obsidian glass skyline",
        duration_s=24.0,
        bpm=120,
        scene_count=4,
    )
    assert sb["ok"] is True
    assert len(sb["scenes"]) == 4
    assert sb["iris_studio_generate_music_video_payload"]["scene_count"] == 4

    cue = tools.studio_dj_choreo_cue(bpm=128, camelot_key="12A", energy="peak")
    assert cue["ok"] is True
    assert cue["harmonic_targets"]["energy_up"] == "1A"
    assert cue["harmonic_targets"]["relative_switch"] == "12B"
