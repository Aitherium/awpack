"""TLS verification regression tests for packs/traffic/tools.py (T5-C7-02)."""

from __future__ import annotations

import importlib.util
import io
import json
import ssl
import urllib.request
from pathlib import Path

PACK_TOOLS = Path(__file__).resolve().parents[1] / "packs" / "traffic" / "tools.py"


def _load_traffic_tools():
    spec = importlib.util.spec_from_file_location("awpack_traffic_tls_test", PACK_TOOLS)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_remote_and_spoofed_https_always_enforce_strict_tls(monkeypatch) -> None:
    monkeypatch.delenv("AITHER_CA_BUNDLE", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("AITHER_ALLOW_INSECURE_LOOPBACK", "1")
    mod = _load_traffic_tools()

    for url in (
        "https://genesis.example.com:8443/api/v1/traffic/meter",
        "https://localhost.attacker.example/api/v1/traffic/meter",
        "https://127.0.0.1.nip.io/api/v1/traffic/meter",
        "https://[::ffff:127.0.0.1]:8001/api/v1/traffic/meter",
        "",
    ):
        ctx = mod._ssl_ctx(url)
        assert ctx.verify_mode == ssl.CERT_REQUIRED, f"expected CERT_REQUIRED for {url!r}"
        assert ctx.check_hostname is True, f"expected check_hostname=True for {url!r}"


def test_loopback_https_is_strict_by_default_and_opt_in_only(monkeypatch) -> None:
    monkeypatch.delenv("AITHER_CA_BUNDLE", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("AITHER_ALLOW_INSECURE_LOOPBACK", raising=False)
    mod = _load_traffic_tools()

    for url in (
        "https://127.0.0.1:8001/api/v1/traffic/meter",
        "https://localhost:8001/api/v1/traffic/meter",
        "https://[::1]:8001/api/v1/traffic/meter",
    ):
        ctx_strict = mod._ssl_ctx(url)
        assert ctx_strict.verify_mode == ssl.CERT_REQUIRED
        assert ctx_strict.check_hostname is True

    monkeypatch.setenv("AITHER_ALLOW_INSECURE_LOOPBACK", "1")
    for url in (
        "https://127.0.0.1:8001/api/v1/traffic/meter",
        "https://localhost:8001/api/v1/traffic/meter",
        "https://[::1]:8001/api/v1/traffic/meter",
    ):
        ctx_opt_in = mod._ssl_ctx(url)
        assert ctx_opt_in.verify_mode == ssl.CERT_NONE
        assert ctx_opt_in.check_hostname is False


def test_genesis_base_is_dynamic_and_call_enforces_strict_remote_tls(monkeypatch) -> None:
    monkeypatch.delenv("AITHER_CA_BUNDLE", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("AITHER_ALLOW_INSECURE_LOOPBACK", "1")
    monkeypatch.setenv("AITHER_INTERNAL_SECRET", "test-secret")
    mod = _load_traffic_tools()

    monkeypatch.setenv("AITHER_GENESIS_URL", "https://genesis.attacker.example:8443/")
    assert mod._genesis_base() == "https://genesis.attacker.example:8443"

    captured = {}

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _fake_urlopen(req, timeout=None, context=None):
        captured["url"] = req.full_url
        captured["verify_mode"] = context.verify_mode if context else None
        captured["check_hostname"] = context.check_hostname if context else None
        return _FakeResp(json.dumps({"ok": True}).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    res = mod.traffic_meter_status(refresh=True)
    assert res == {"ok": True}
    assert captured["url"] == "https://genesis.attacker.example:8443/api/v1/traffic/meter?refresh=true"
    assert captured["verify_mode"] == ssl.CERT_REQUIRED
    assert captured["check_hostname"] is True
