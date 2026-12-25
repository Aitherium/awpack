"""Tests for the first-party awbeam sovereign remote desktop awpack."""

from __future__ import annotations

import importlib.util
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parents[1]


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
    assert doc["licence"] == "Apache-2.0"
    assert doc["status"] == "published"
    assert len(doc["tools"]) == 6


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


def test_destructive_actions_fail_closed_without_confirmation():
    tools = _load("awbeam_tools_gate", "tools.py")
    r1 = tools.awbeam_assist_session(action="request", host="100.64.0.3", mode="control", confirm_control=False)
    assert r1["ok"] is False and r1["blocked"] == "approval_required"
    r2 = tools.awbeam_recover_host(host="100.64.0.8", action="reboot_host", confirm_b2=False)
    assert r2["ok"] is False and r2["blocked"] == "approval_required"
