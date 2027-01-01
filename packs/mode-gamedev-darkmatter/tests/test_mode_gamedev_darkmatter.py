"""Unit tests for awpack/packs/mode-gamedev-darkmatter."""

from __future__ import annotations

import importlib.util
import json
import re
import urllib.error
from pathlib import Path
from unittest.mock import patch

import yaml

PACK_DIR = Path(__file__).resolve().parent.parent

_EMOJI_RE = re.compile(
    "["
    "\U0001f300-\U0001f5ff"
    "\U0001f600-\U0001f64f"
    "\U0001f680-\U0001f6ff"
    "\U0001f700-\U0001f77f"
    "\U0001f780-\U0001f7ff"
    "\U0001f800-\U0001f8ff"
    "\U0001f900-\U0001f9ff"
    "\U0001fa00-\U0001fa6f"
    "\U0001fa70-\U0001faff"
    "\u2600-\u26ff"
    "\u2700-\u27bf"
    "\ufe0f"
    "\u200d"
    "]"
)


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_mode_gamedev_darkmatter_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_pack_validates_manifest_and_registers_all_4_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR, community=False)
    assert rep.ok, [str(f) for f in rep.findings]

    manifest = yaml.safe_load((PACK_DIR / "pack.yaml").read_text(encoding="utf-8"))
    assert manifest["schema"] == "aither.pack/v2"
    assert manifest["id"] == "mode-gamedev-darkmatter"
    assert manifest["version"] == "0.1.0"
    assert manifest["license"] == "Apache-2.0"
    assert manifest["status"] == "preview"

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "gamedev_pack_status",
        "gamedev_scaffold_project",
        "gamedev_world_rollout_plan",
        "gamedev_export_twin_kit",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_gamedev_pack_status_booleans_zero_secret_leak_and_ssrf_guard(monkeypatch, tmp_path):
    tools = _load_tools()

    dm_dir = tmp_path / "dark-matters"
    (dm_dir / "engine").mkdir(parents=True)
    (dm_dir / "package.json").write_text('{"name": "dark-matters"}\n', encoding="utf-8")

    sentinels = {
        "OPENROUTER_API_KEY": "sentinel-openrouter-secret-do-not-leak-01",
        "ANTHROPIC_API_KEY": "sentinel-anthropic-secret-do-not-leak-02",
        "OPENAI_API_KEY": "",
        "GEMINI_API_KEY": "sentinel-gemini-secret-do-not-leak-04",
    }
    for k, v in sentinels.items():
        if v:
            monkeypatch.setenv(k, v)
        else:
            monkeypatch.delenv(k, raising=False)

    fake_probe = {
        "ok": True,
        "reachable": True,
        "status_code": 200,
        "port": 8793,
        "url": "https://127.0.0.1:8793/health",
        "service": "AitherSaga",
        "service_status": "healthy",
        "ssrf_blocked": False,
    }
    with patch.object(tools, "_probe_local_service", return_value=fake_probe):
        st = tools.gamedev_pack_status(darkmatter_dir=str(dm_dir))

    assert st["ok"] is True
    assert st["darkmatter"]["ready"] is True
    assert st["darkmatter"]["procedural_stick_figures"] is False
    assert st["byok_keys"] == {
        "OPENROUTER_API_KEY": True,
        "ANTHROPIC_API_KEY": True,
        "OPENAI_API_KEY": False,
        "GEMINI_API_KEY": True,
    }
    for val in st["byok_keys"].values():
        assert isinstance(val, bool)

    serialized = json.dumps(st)
    for secret in sentinels.values():
        if secret:
            assert secret not in serialized, "API key value leaked into status output"

    # SSRF guard: cloud metadata and external hosts must fail closed
    blocked = tools.gamedev_pack_status(
        saga_url="http://169.254.169.254/latest/meta-data",
        prometheus_url="https://example.com:8178",
        darkmatter_dir=str(dm_dir),
    )
    assert blocked["ok"] is False
    assert blocked["services"]["saga"]["ssrf_blocked"] is True
    assert blocked["services"]["prometheus"]["ssrf_blocked"] is True
    assert len(blocked["ssrf_violations"]) == 2

    # Redirect handler must fail closed on 3xx
    handler = tools._NoRedirectHandler()

    class _DummyReq:
        full_url = "http://127.0.0.1:8793/health"

    try:
        handler.redirect_request(_DummyReq(), None, 302, "Found", {}, "http://169.254.169.254/")
        raise AssertionError("Expected HTTPError on redirect")
    except urllib.error.HTTPError as exc:
        assert exc.code == 302
        assert "SSRF policy" in str(exc.reason)


def test_gamedev_scaffold_project_writes_valid_manifests(tmp_path):
    tools = _load_tools()

    res = tools.gamedev_scaffold_project(
        project_name="obsidian-frontier",
        genre="sci-fi-rpg",
        target_dir=str(tmp_path),
        world_seed=4242,
    )
    assert res["ok"] is True
    assert res["created"] is True
    assert res["world_seed"] == 4242
    assert set(res["files"]) == {
        "awdk.twins.yaml",
        "darkmatter.scene.json",
        "prometheus.sim.yaml",
        "saga.worldgraph.json",
    }

    proj = tmp_path / "obsidian-frontier"
    scene = json.loads((proj / "darkmatter.scene.json").read_text(encoding="utf-8"))
    assert scene["renderer"]["engine"] == "threejs-webgl2"
    assert scene["visual_policy"]["procedural_stick_figures"] is False
    assert scene["visual_policy"]["skeleton_standard"] == "kimodo-51-bone-vrma"
    assert any(clip.endswith(".vrma") for clip in scene["avatars"][0]["vrma_clips"])

    world = json.loads((proj / "saga.worldgraph.json").read_text(encoding="utf-8"))
    assert world["d20_rules"]["die"] == "1d20"
    assert len(world["nodes"]) >= 3
    assert len(world["factions"]) >= 2
    assert len(world["quests"]) >= 1

    sim = yaml.safe_load((proj / "prometheus.sim.yaml").read_text(encoding="utf-8"))
    assert sim["prometheus_engine"]["port"] == 8178
    assert sim["world_seed"] == 4242
    assert sim["physics_constraints"]["clip_budget"] == 0

    twins = yaml.safe_load((proj / "awdk.twins.yaml").read_text(encoding="utf-8"))
    assert twins["pack"] == "mode-gamedev-darkmatter"
    assert twins["mcp"]["endpoint"] == "https://mcp.aitherium.com/mcp"
    assert {t["id"] for t in twins["twins"]} == {"saga", "prometheus", "demi", "iris"}


def test_gamedev_scaffold_project_rejects_path_traversal_and_symlinks(tmp_path):
    tools = _load_tools()
    base = tmp_path / "workspace"
    base.mkdir()

    bad_names = [
        "../escape",
        "..\\escape",
        "nested/proj",
        "nested\\proj",
        ".hidden",
        "..",
        "a",
        "Bad_Caps",
        "proj:colon",
        "proj\x00null",
    ]
    for bad in bad_names:
        res = tools.gamedev_scaffold_project(bad, "rpg", str(base))
        assert res["ok"] is False, f"Expected rejection for {bad!r}"
        assert res.get("created") is False

    # Reject '..' in target_dir
    res_dotdot = tools.gamedev_scaffold_project(
        "valid-game", "rpg", str(base / "sub" / ".." / "escape")
    )
    assert res_dotdot["ok"] is False

    # Reject symlinked target_dir
    outside = tmp_path / "outside"
    outside.mkdir()
    sym_target = tmp_path / "sym-workspace"
    sym_target.symlink_to(outside)
    res_sym = tools.gamedev_scaffold_project("valid-game", "rpg", str(sym_target))
    assert res_sym["ok"] is False
    assert not (outside / "valid-game").exists()

    # Reject filesystem root
    res_root = tools.gamedev_scaffold_project("valid-game", "rpg", "/")
    assert res_root["ok"] is False


def test_gamedev_world_rollout_plan_deterministic_offline_and_ssrf_guard():
    tools = _load_tools()

    offline_probe = {
        "ok": True,
        "reachable": False,
        "status_code": 0,
        "port": 8178,
        "url": "https://127.0.0.1:8178/health",
        "error": "ConnectionRefusedError",
        "ssrf_blocked": False,
    }
    with patch.object(tools, "_probe_local_service", return_value=offline_probe):
        plan_a = tools.gamedev_world_rollout_plan(
            premise="Orbital elevator lockout during a faction summit",
            entities=["Envoy Mara", "Drone Kestrel", "Archivist Sol"],
            physics_constraints={"gravity_mps2": -3.72, "max_velocity_mps": 9.5},
            steps=4,
        )
        plan_b = tools.gamedev_world_rollout_plan(
            premise="Orbital elevator lockout during a faction summit",
            entities=["Envoy Mara", "Drone Kestrel", "Archivist Sol"],
            physics_constraints={"gravity_mps2": -3.72, "max_velocity_mps": 9.5},
            steps=4,
        )

    assert plan_a["ok"] is True
    assert plan_a == plan_b
    assert plan_a["prometheus_runtime"]["offline_fallback"] is True
    assert plan_a["prometheus_runtime"]["mode"] == "deterministic-offline-fallback"
    assert len(plan_a["saga_narrative"]["beats"]) == 4
    assert plan_a["darkmatter_scene_graph"]["procedural_stick_figures"] is False
    assert len(plan_a["darkmatter_scene_graph"]["nodes"]) == 3
    assert len(plan_a["prometheus_counterfactual_rollouts"]["branches"]) == 3
    assert (
        plan_a["prometheus_counterfactual_rollouts"]["physics_constraints"]["gravity_mps2"]
        == -3.72
    )

    # SSRF guard blocks external prometheus_url
    ssrf_plan = tools.gamedev_world_rollout_plan(
        premise="Test SSRF guard",
        entities=["Hero"],
        prometheus_url="http://169.254.169.254:8178",
    )
    assert ssrf_plan["ok"] is False
    assert ssrf_plan.get("ssrf_blocked") is True


def test_gamedev_export_twin_kit_sovereign_byok_and_zero_secret_leak(monkeypatch):
    tools = _load_tools()

    monkeypatch.setenv("AITHER_SK", "sentinel-aither-sk-must-not-appear")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sentinel-openrouter-must-not-appear")

    sov = tools.gamedev_export_twin_kit()
    assert sov["ok"] is True
    assert sov["zero_secret"] is True
    assert sov["provider"] == "sovereign"
    assert sov["mcp_url"] == "https://mcp.aitherium.com/mcp"
    assert sov["agents"] == ["saga", "prometheus", "demi", "iris"]
    assert sov["mcp_json"]["mcpServers"]["aitherium"]["url"] == "https://mcp.aitherium.com/mcp"
    assert (
        sov["mcp_json"]["mcpServers"]["aitherium"]["headers"]["X-Aither-Pack"]
        == "mode-gamedev-darkmatter"
    )

    byok = tools.gamedev_export_twin_kit(
        agents=["saga", "demi"],
        provider="openrouter",
        model="anthropic/claude-3.5-sonnet",
    )
    assert byok["ok"] is True
    assert byok["provider"] == "openrouter"
    assert byok["api_key_env"] == "OPENROUTER_API_KEY"
    assert byok["agents"] == ["saga", "demi"]

    parsed_mcp = json.loads(byok["files"][".mcp.json"])
    auth_header = parsed_mcp["mcpServers"]["aitherium"]["headers"]["Authorization"]
    assert auth_header == "Bearer ${AITHER_SK}"
    parsed_yaml = yaml.safe_load(byok["files"]["awdk.twins.yaml"])
    assert parsed_yaml["model_runtime"]["api_key_env"] == "OPENROUTER_API_KEY"

    dumped = json.dumps({"sov": sov, "byok": byok})
    assert "sentinel-aither-sk-must-not-appear" not in dumped
    assert "sentinel-openrouter-must-not-appear" not in dumped

    # Invalid provider & unknown agent fail closed
    assert tools.gamedev_export_twin_kit(provider="unknown-cloud")["ok"] is False
    assert tools.gamedev_export_twin_kit(agents=["saga", "hacker"])["ok"] is False


def test_zero_emojis_across_all_pack_files():
    checked = 0
    for path in sorted(PACK_DIR.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        if path.suffix not in (".py", ".yaml", ".yml", ".md", ".json"):
            continue
        text = path.read_text(encoding="utf-8")
        match = _EMOJI_RE.search(text)
        assert match is None, f"Emoji character {match.group(0)!r} found in {path}"
        checked += 1
    assert checked >= 6
