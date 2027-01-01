"""Unit tests for awpack/packs/mode-iris-eusyra-studio."""

from __future__ import annotations

import importlib.util
import ssl
import sys
from pathlib import Path
from unittest.mock import patch

PACK_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PACK_DIR.parents[2]
AWDK_DIR = REPO_ROOT / "awdk"
if AWDK_DIR.is_dir() and str(AWDK_DIR) not in sys.path:
    sys.path.insert(0, str(AWDK_DIR))


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_mode_iris_studio_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mode_iris_eusyra_studio_validates_builds_and_registers_all_3_tools(tmp_path: Path):
    from adk.pack_author import build, dev_load, validate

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

    built = build(PACK_DIR, tmp_path)
    assert built.tarball.is_file()
    assert len(built.sha256) == 64
    assert built.files >= 5
    assert built.size > 0


def test_studio_mode_status_canonical_url_and_fleet_lanes(monkeypatch):
    tools = _load_tools()
    monkeypatch.delenv("IRIS_STUDIO_URL", raising=False)
    monkeypatch.delenv("AITHER_MICROSCHEDULER_URL", raising=False)
    monkeypatch.delenv("AWZEAL_PLANE1_URL", raising=False)
    with patch.object(
        tools, "_probe_engines", return_value={"ok": True, "status": 200, "body": {}}
    ):
        st = tools.studio_mode_status()
    assert st["ok"] is True
    assert st["missing_packs"] == []
    assert st["studio_url"] == "https://eusyra.com"
    assert st["engines_reachable"] is True
    lanes = st["fleet_lanes"]
    assert lanes["microscheduler_url"] == "https://127.0.0.1:8150"
    assert lanes["media_plane_url"] == "http://127.0.0.1:8098"
    assert lanes["media_plane_services"] == ["kimodo", "chatterbox"]
    assert lanes["eusyra_sound_url"] == "http://127.0.0.1:4195"
    assert lanes["iris_local_url"] == "https://127.0.0.1:8786"


def test_tls_discipline_and_zero_retired_models():
    tools = _load_tools()
    src = (PACK_DIR / "tools.py").read_text(encoding="utf-8")
    for forbidden in (
        "CERT_NONE",
        "check_hostname = False",
        "verify=False",
        "iris.a30.run",
        "deepseek-v4-flash-pool",
        "deepseek-v4.1-flash-pool",
        "AitherZeal 35B v2.2",
        "aitherapex-284b",
    ):
        assert forbidden not in src, f"Forbidden string {forbidden!r} found in tools.py"

    # Even for loopback HTTPS, verification stays strictly enabled.
    ctx = tools._ssl_context("https://127.0.0.1:8786/api/studio/engines")
    assert ctx is not None
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert tools._ssl_context("http://127.0.0.1:4195/health") is None

    # Non-HTTP(S) schemes are refused.
    bad = tools._probe_engines("file:///etc/passwd")
    assert bad["ok"] is False
    assert "Invalid studio URL scheme" in bad["error"]


def test_storyboard_plan_and_dj_choreo_validation():
    tools = _load_tools()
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

    bad_sb = tools.studio_storyboard_plan(
        title="Bad",
        music_prompt="x",
        visual_theme="ok theme",
    )
    assert bad_sb["ok"] is False

    bad_num = tools.studio_storyboard_plan(
        title="Bad Num",
        music_prompt="warm synth",
        visual_theme="noir rain",
        bpm="not-a-number",
    )
    assert bad_num["ok"] is False

    cue = tools.studio_dj_choreo_cue(bpm=128, camelot_key="12A", energy="peak")
    assert cue["ok"] is True
    assert cue["musical_key"] == "Db Minor"
    assert cue["harmonic_targets"]["energy_up"] == "1A"
    assert cue["harmonic_targets"]["energy_down"] == "11A"
    assert cue["harmonic_targets"]["relative_switch"] == "12B"
    assert cue["choreography"]["skeleton_standard"] == "kimodo-51-bone-vrma"

    wrap_down = tools.studio_dj_choreo_cue(bpm=118, camelot_key="1A", energy="warmup")
    assert wrap_down["ok"] is True
    assert wrap_down["harmonic_targets"]["energy_down"] == "12A"
    assert wrap_down["choreography"]["recommended_vrma_clip"] == "stage_warmup_sway.vrma"

    bad_key = tools.studio_dj_choreo_cue(bpm=124, camelot_key="13Z")
    assert bad_key["ok"] is False
    bad_bpm = tools.studio_dj_choreo_cue(bpm="fast", camelot_key="8A")
    assert bad_bpm["ok"] is False
