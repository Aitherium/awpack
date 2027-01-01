"""Offline unit tests for the persona ToolPack (manifests, shelf, and all 7 tools)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

PACK_DIR = Path(__file__).resolve().parents[1]
PACKS_DIR = PACK_DIR.parent
AWPACK_ROOT = PACKS_DIR.parent

EXPECTED_TOOLS = (
    "persona_status",
    "persona_animate",
    "persona_set_character",
    "persona_speak_state",
    "persona_audio_level",
    "persona_mute_microphone",
    "persona_mute_output",
)


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, PACK_DIR / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_manifests_and_shelf_register_persona_cleanly():
    pack_doc = yaml.safe_load((PACK_DIR / "pack.yaml").read_text(encoding="utf-8"))
    tp_doc = yaml.safe_load((PACK_DIR / ".toolpack.yaml").read_text(encoding="utf-8"))

    assert pack_doc["schema"] == "aither.pack/v2"
    assert pack_doc["kind"] == "toolpack"
    assert pack_doc["id"] == "persona"
    assert pack_doc["tier"] == "free"
    assert tuple(pack_doc["tools"]) == EXPECTED_TOOLS

    assert tp_doc["id"] == "persona"
    assert tp_doc["version"] == pack_doc["version"]
    assert tp_doc["tier"] == "free"
    assert tp_doc["mcp_tools"] == ["persona_*"]

    if str(AWPACK_ROOT) not in sys.path:
        sys.path.insert(0, str(AWPACK_ROOT))
    from awpack.cli import PackRegistry

    shelf_doc = yaml.safe_load((PACKS_DIR / "shelf.yaml").read_text(encoding="utf-8"))
    assert shelf_doc["provenance"] == "first-party"
    listed = [
        pid
        for key, vals in shelf_doc.items()
        if key != "provenance" and isinstance(vals, list)
        for pid in vals
    ]
    assert "persona" in listed

    reg = PackRegistry(PACKS_DIR)
    reg.discover()
    assert not reg.errors, reg.errors
    manifest = reg.get("persona")
    assert manifest is not None and manifest["id"] == "persona"
    assert tuple(manifest["tools"]) == EXPECTED_TOOLS


def test_register_exposes_all_seven_tools_with_read_write_classes():
    init_mod = _load("persona_init_test", "__init__.py")
    seen: Dict[str, str] = {}

    class _Reg:
        def register(self, fn, *, name, description, action_class):
            assert callable(fn)
            assert description
            seen[name] = action_class

    count = init_mod.register(_Reg())
    assert count == 7
    assert tuple(seen.keys()) == EXPECTED_TOOLS
    assert seen["persona_status"] == "read"
    for write_name in EXPECTED_TOOLS[1:]:
        assert seen[write_name] == "write"


def test_endpoint_env_precedence(monkeypatch):
    tools = _load("persona_tools_env", "tools.py")
    for key in ("AITHER_PERSONA_URL", "AWDESK_URL", "DESK_BRIDGE_PORT"):
        monkeypatch.delenv(key, raising=False)

    assert tools._base_url() == "http://127.0.0.1:47931"

    monkeypatch.setenv("DESK_BRIDGE_PORT", "47999")
    assert tools._base_url() == "http://127.0.0.1:47999"

    monkeypatch.setenv("AWDESK_URL", "http://127.0.0.1:48001/")
    assert tools._base_url() == "http://127.0.0.1:48001"

    monkeypatch.setenv("AITHER_PERSONA_URL", "http://127.0.0.1:48002/")
    assert tools._base_url() == "http://127.0.0.1:48002"


def test_persona_status_online_and_offline(monkeypatch):
    tools = _load("persona_tools_status", "tools.py")
    monkeypatch.delenv("ADK_PERSONA", raising=False)
    monkeypatch.setenv("AITHER_PERSONA_URL", "http://127.0.0.1:47931")

    sample_health = {
        "ok": True,
        "lastState": {
            "phase": "active",
            "activity": "listening",
            "microphoneMuted": False,
            "outputMuted": False,
        },
        "avatar": {"x": 1500, "y": 700, "width": 320, "height": 480},
        "stage": {"room": True, "onStage": ["aither"]},
        "panelMode": "desk",
    }
    monkeypatch.setattr(tools, "_http_request", lambda m, u, **kw: (200, sample_health, None))

    live = tools.persona_status()
    assert live["ok"] is True
    assert live["available"] is True
    assert live["status"] == 200
    assert live["lastState"]["activity"] == "listening"
    assert live["avatar"]["width"] == 320
    assert live["stage"]["room"] is True
    assert live["mobile_deep_link"] == "aither://persona"
    assert live["desktop_extension"] == "persona"

    monkeypatch.setattr(
        tools,
        "_http_request",
        lambda m, u, **kw: (0, None, "URLError: connection refused"),
    )
    offline = tools.persona_status()
    assert offline["ok"] is False
    assert offline["available"] is False
    assert offline["status"] == 0
    assert "connection refused" in offline["error"]
    assert offline["mobile_deep_link"] == "aither://persona"
    assert offline["desktop_extension"] == "persona"


def test_persona_animate_validation_and_events(monkeypatch):
    tools = _load("persona_tools_anim", "tools.py")
    monkeypatch.delenv("ADK_PERSONA", raising=False)
    calls: List[Tuple[str, str, Any]] = []

    def _fake_req(method, url, *, payload=None, **_kw):
        calls.append((method, url, payload))
        return 202, {}, None

    monkeypatch.setattr(tools, "_http_request", _fake_req)

    r1 = tools.persona_animate("happy")
    assert r1["ok"] is True and r1["sent"] is True and r1["animation"] == "HAPPY"
    assert r1["mobile_deep_link"] == "aither://persona"
    assert r1["desktop_extension"] == "persona"

    r2 = tools.persona_animate("finger-gun")
    assert r2["ok"] is True and r2["animation"] == "FINGER_GUN"

    r3 = tools.persona_animate("celebrate")
    assert r3["ok"] is True and r3["animation"] == "DANCE"

    r4 = tools.persona_animate("FILE:wave_hello.vrma")
    assert r4["ok"] is True and r4["animation"] == "FILE:wave_hello.vrma"

    bad = tools.persona_animate("../evil.vrma")
    assert bad["ok"] is False and bad["sent"] is False and bad["status"] == 422
    assert len(calls) == 4
    assert calls[0][2] == {"type": "animation", "animation": "HAPPY"}
    assert calls[3][2] == {"type": "animation", "animation": "FILE:wave_hello.vrma"}


def test_persona_set_character_mcp_refusal_and_legacy_fallback(monkeypatch):
    tools = _load("persona_tools_char", "tools.py")
    monkeypatch.delenv("ADK_PERSONA", raising=False)

    # 1. MCP success
    monkeypatch.setattr(
        tools,
        "_http_request",
        lambda m, u, **kw: (
            200,
            {"result": {"content": [{"type": "text", "text": "Desk switched to aither."}]}},
            None,
        ),
    )
    ok_res = tools.persona_set_character("aither")
    assert ok_res["ok"] is True and ok_res["switched"] is True and ok_res["transport"] == "mcp"
    assert ok_res["mobile_deep_link"] == "aither://persona"

    # 2. MCP refusal reported honestly
    monkeypatch.setattr(
        tools,
        "_http_request",
        lambda m, u, **kw: (
            200,
            {"result": {"content": [{"type": "text", "text": "ghost was not shown"}]}},
            None,
        ),
    )
    ref_res = tools.persona_set_character("ghost")
    assert ref_res["ok"] is False and ref_res["sent"] is True and ref_res["switched"] is False

    # 3. Legacy fallback when /mcp is 404
    seen_urls: List[str] = []

    def _legacy_req(method, url, *, payload=None, **_kw):
        seen_urls.append(url)
        if url.endswith("/mcp"):
            return 404, {}, "Not Found"
        assert payload == {"type": "character", "character": "lyra"}
        return 202, {}, None

    monkeypatch.setattr(tools, "_http_request", _legacy_req)
    fb_res = tools.persona_set_character("lyra")
    assert fb_res["ok"] is True and fb_res["transport"] == "events"
    assert seen_urls[-1].endswith("/events")

    # 4. Path traversal rejected
    bad = tools.persona_set_character("../etc/passwd")
    assert bad["ok"] is False and bad["status"] == 422


def test_state_and_mute_tools_merge_health_state_and_audio_level_clamps(monkeypatch):
    tools = _load("persona_tools_state", "tools.py")
    monkeypatch.delenv("ADK_PERSONA", raising=False)
    posted: List[Dict[str, Any]] = []

    def _fake_req(method, url, *, payload=None, **_kw):
        if method == "GET" and url.endswith("/health"):
            return (
                200,
                {
                    "ok": True,
                    "lastState": {
                        "phase": "active",
                        "activity": "listening",
                        "microphoneMuted": False,
                        "outputMuted": True,
                    },
                },
                None,
            )
        assert method == "POST" and url.endswith("/events")
        assert isinstance(payload, dict)
        posted.append(payload)
        return 202, {}, None

    monkeypatch.setattr(tools, "_http_request", _fake_req)

    s_res = tools.persona_speak_state("speaking")
    assert s_res["ok"] is True and s_res["activity"] == "speaking"
    assert posted[-1] == {
        "type": "state",
        "state": {
            "phase": "active",
            "activity": "speaking",
            "microphoneMuted": False,
            "outputMuted": True,
        },
    }

    bad_s = tools.persona_speak_state("singing")
    assert bad_s["ok"] is False and bad_s["status"] == 422

    m_mic = tools.persona_mute_microphone(True)
    assert m_mic["ok"] is True and m_mic["muted"] is True
    assert posted[-1]["state"]["microphoneMuted"] is True
    assert posted[-1]["state"]["outputMuted"] is True

    m_out = tools.persona_mute_output(False)
    assert m_out["ok"] is True and m_out["muted"] is False
    assert posted[-1]["state"]["outputMuted"] is False
    assert posted[-1]["state"]["activity"] == "listening"

    lvl_hi = tools.persona_audio_level(2.5)
    assert lvl_hi["ok"] is True and lvl_hi["level"] == 1.0
    assert posted[-1] == {"type": "audio-level", "level": 1.0}

    lvl_lo = tools.persona_audio_level(-0.4)
    assert lvl_lo["ok"] is True and lvl_lo["level"] == 0.0

    lvl_nan = tools.persona_audio_level(float("nan"))
    assert lvl_nan["ok"] is False and lvl_nan["status"] == 422


def test_adk_persona_zero_disables_all_tools_without_network(monkeypatch):
    tools = _load("persona_tools_disabled", "tools.py")
    monkeypatch.setenv("ADK_PERSONA", "0")

    def _boom(*_a, **_kw):
        raise AssertionError("network must not be called when ADK_PERSONA=0")

    monkeypatch.setattr(tools, "_http_request", _boom)

    assert tools.persona_status()["reason"] == "ADK_PERSONA=0"
    assert tools.persona_animate("HAPPY")["reason"] == "ADK_PERSONA=0"
    assert tools.persona_set_character("aither")["reason"] == "ADK_PERSONA=0"
    assert tools.persona_speak_state("speaking")["reason"] == "ADK_PERSONA=0"
    assert tools.persona_audio_level(0.5)["reason"] == "ADK_PERSONA=0"
    assert tools.persona_mute_microphone(True)["reason"] == "ADK_PERSONA=0"
    assert tools.persona_mute_output(True)["reason"] == "ADK_PERSONA=0"
