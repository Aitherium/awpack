"""Tests for the first-party awbeam sovereign remote desktop awpack."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parents[1]
PACKS_DIR = PACK_DIR.parent
AWPACK_ROOT = PACKS_DIR.parent


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, PACK_DIR / rel)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def test_pack_manifest_is_apache_and_lists_all_tools():
    import yaml

    doc = yaml.safe_load((PACK_DIR / "pack.yaml").read_text(encoding="utf-8"))
    assert doc["id"] == "awbeam"
    assert str(doc["licence"]).startswith("Apache-2.0")
    assert doc["status"] == "published"
    assert len(doc["tools"]) == 6


def test_shelf_registers_awbeam_cleanly():
    import yaml

    if str(AWPACK_ROOT) not in sys.path:
        sys.path.insert(0, str(AWPACK_ROOT))
    from awpack.cli import PackRegistry

    shelf_doc = yaml.safe_load((PACKS_DIR / "shelf.yaml").read_text(encoding="utf-8"))
    assert shelf_doc["provenance"] == "first-party"
    assert "awbeam" in (shelf_doc.get("remote_desktop") or [])

    reg = PackRegistry(PACKS_DIR)
    reg.discover()
    assert not reg.errors, reg.errors
    assert reg.provenance == "first-party"
    manifest = reg.get("awbeam")
    assert manifest is not None and manifest["id"] == "awbeam"
    assert len(manifest["tools"]) == 6


def test_register_exposes_all_six_tools():
    init_mod = _load("awbeam_init_test", "__init__.py")
    seen = []
    count = init_mod.register(seen.append)
    assert count == 6
    assert [fn.__name__ for fn in seen] == [
        "awbeam_hosts",
        "awbeam_host_health",
        "awbeam_canary_nvenc",
        "awbeam_connect_info",
        "awbeam_assist_session",
        "awbeam_recover_host",
    ]


def test_parse_sunshine_xml_nvenc_vs_software():
    tools = _load("awbeam_tools_test", "tools.py")
    nvenc = tools.parse_sunshine_serverinfo(
        '<root status_code="200"><hostname>DESKTOP-EG38V5F</hostname>'
        '<ServerCodecModeSupport>852225</ServerCodecModeSupport>'
        '<currentgame>0</currentgame><state>SUNSHINE_SERVER_FREE</state></root>'
    )
    sw = tools.parse_sunshine_serverinfo(
        '<root status_code="200"><hostname>DESKTOP-EG38V5F</hostname>'
        '<ServerCodecModeSupport>786689</ServerCodecModeSupport>'
        '<currentgame>881448767</currentgame><state>SUNSHINE_SERVER_BUSY</state></root>'
    )
    assert nvenc and nvenc["nvenc_capable"] is True and nvenc["busy"] is False
    assert sw and sw["nvenc_capable"] is False and sw["busy"] is True


def test_host_health_reports_input_capable_and_xwayland_override(tmp_path, monkeypatch):
    tools = _load("awbeam_tools_health", "tools.py")
    detect = tools.detect_rescue_input_capability

    # Direct capability detection checks (Linux ydotool/wtype + Windows SendInput)
    assert detect(None) == {"input_capable": False, "input_backends": []}
    assert detect({"ok": True, "ydotool": False, "wtype": False}) == {
        "input_capable": False,
        "input_backends": [],
    }
    assert detect({"ok": True, "ydotool": True, "wtype": False}) == {
        "input_capable": True,
        "input_backends": ["ydotool"],
    }
    assert detect({"ok": True, "ydotool": False, "wtype": True}) == {
        "input_capable": True,
        "input_backends": ["wtype"],
    }
    win_cap = detect(
        {
            "ok": True,
            "platform": "win32",
            "service": "awbeam-rescue-win",
            "transport": "cpu_gdi_rescue",
        }
    )
    assert win_cap == {"input_capable": True, "input_backends": ["SendInput"]}
    assert detect({"ok": True, "send_input": True}) == {
        "input_capable": True,
        "input_backends": ["SendInput"],
    }
    assert detect({"ok": True, "platform": "win32", "input_capable": False}) == {
        "input_capable": False,
        "input_backends": [],
    }

    # Local Moonlight XWayland override check
    fake_home = tmp_path / "home"
    ov_dir = fake_home / ".local" / "share" / "flatpak" / "overrides"
    ov_path = ov_dir / "com.moonlight_stream.Moonlight"
    monkeypatch.setattr(tools.Path, "home", staticmethod(lambda: fake_home))
    assert tools.check_xwayland_override()["ok"] is False

    ov_dir.mkdir(parents=True)
    ov_path.write_text(
        "[Context]\nsockets=wayland;x11;\n[Environment]\nSDL_VIDEODRIVER=x11\n",
        encoding="utf-8",
    )
    assert tools.check_xwayland_override()["ok"] is False

    ov_path.write_text(
        "[Context]\nsockets=!wayland;x11;\n\n"
        "[Environment]\nSDL_VIDEODRIVER=x11\nQT_QPA_PLATFORM=xcb\n",
        encoding="utf-8",
    )
    assert tools.check_xwayland_override()["ok"] is True

    # End-to-end awbeam_host_health wiring
    def _fake_get(url: str, timeout: float = 2.0):
        if ":47989/serverinfo" in url:
            return (
                '<root status_code="200"><hostname>DESKTOP-EG38V5F</hostname>'
                '<ServerCodecModeSupport>852225</ServerCodecModeSupport>'
                '<currentgame>0</currentgame><state>SUNSHINE_SERVER_FREE</state></root>'
            )
        if ":9449/api/status" in url:
            return json.dumps({"ok": True, "platform": "win32", "service": "awbeam-rescue-win"})
        return None

    monkeypatch.setattr(tools, "_http_get", _fake_get)
    monkeypatch.setattr(tools, "_tcp_open", lambda h, p, timeout=1.0: True)
    monkeypatch.setattr(tools, "_read_host_vram_remote_guard", lambda: None)

    health = tools.awbeam_host_health("100.64.0.8")
    assert health["ok"] is True
    assert health["verdict"] == "healthy"
    assert health["input_capable"] is True
    assert health["browser_rescue"]["input_capable"] is True
    assert "SendInput" in health["browser_rescue"]["input_backends"]
    assert health["xwayland_override_ok"] is True


def test_connect_info_includes_mobile_deep_link_and_android_pkg(monkeypatch):
    tools = _load("awbeam_tools_connect", "tools.py")
    monkeypatch.setattr(
        tools,
        "awbeam_host_health",
        lambda host="100.64.0.8": {
            "ok": True,
            "host": host,
            "verdict": "healthy",
            "ports": {},
            "sunshine": {"nvenc_capable": True, "busy": False},
            "browser_rescue": {
                "reachable": True,
                "url": f"http://{host}:9449/",
                "input_capable": True,
            },
            "input_capable": True,
            "xwayland_override_ok": True,
            "host_vram_guard": None,
        },
    )

    info = tools.awbeam_connect_info(host="100.64.0.8", app="Desktop")
    assert info["ok"] is True
    assert info["recommended_transport"] == "sunshine_nvenc"
    assert info["command"] == "awnix-remote connect 100.64.0.8 --app Desktop"
    assert info["browser_rescue_url"] == "http://100.64.0.8:9449/"
    assert info["mobile_deep_link"] == "aither://beam?host=100.64.0.8&app=Desktop"
    assert info["android_moonlight_pkg"] == "com.limelight"

    encoded = tools.awbeam_connect_info(host="100.64.0.8", app="Steam Big Picture")
    assert encoded["mobile_deep_link"] == "aither://beam?host=100.64.0.8&app=Steam%20Big%20Picture"


def test_destructive_actions_fail_closed_without_confirmation():
    tools = _load("awbeam_tools_gate", "tools.py")
    r1 = tools.awbeam_assist_session(
        action="request",
        host="192.0.2.3",
        mode="control",
        confirm_control=False,
    )
    assert r1["ok"] is False and r1["blocked"] == "approval_required"
    r2 = tools.awbeam_recover_host(host="192.0.2.8", action="reboot_host", confirm_b2=False)
    assert r2["ok"] is False and r2["blocked"] == "approval_required"
