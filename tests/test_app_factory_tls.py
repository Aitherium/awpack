"""TLS verification regression tests for packs/app-factory/__init__.py (AWPACK-02)."""

from __future__ import annotations

import importlib.util
import ssl
from pathlib import Path

PACK_INIT = Path(__file__).resolve().parents[1] / "packs" / "app-factory" / "__init__.py"


def _load_app_factory():
    spec = importlib.util.spec_from_file_location("awpack_app_factory_tls_test", PACK_INIT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_remote_https_always_enforces_strict_tls_verification(monkeypatch) -> None:
    monkeypatch.delenv("AITHER_CA_BUNDLE", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.setenv("AITHER_ALLOW_INSECURE_LOOPBACK", "1")
    mod = _load_app_factory()

    # Even with AITHER_ALLOW_INSECURE_LOOPBACK=1, remote hosts MUST strictly verify TLS
    ctx_remote = mod._ssl_ctx("https://shop.aitherium.com/v1/shop/apps/admin/orders")
    assert ctx_remote.verify_mode == ssl.CERT_REQUIRED
    assert ctx_remote.check_hostname is True

    # Default call with no URL also strictly verifies TLS
    ctx_default = mod._ssl_ctx()
    assert ctx_default.verify_mode == ssl.CERT_REQUIRED
    assert ctx_default.check_hostname is True


def test_loopback_https_is_strict_by_default_and_opt_in_only(monkeypatch) -> None:
    monkeypatch.delenv("AITHER_CA_BUNDLE", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("AITHER_ALLOW_INSECURE_LOOPBACK", raising=False)
    mod = _load_app_factory()

    ctx_strict = mod._ssl_ctx("https://127.0.0.1:8252/v1/shop/apps/admin/orders")
    assert ctx_strict.verify_mode == ssl.CERT_REQUIRED
    assert ctx_strict.check_hostname is True

    monkeypatch.setenv("AITHER_ALLOW_INSECURE_LOOPBACK", "1")
    ctx_opt_in = mod._ssl_ctx("https://127.0.0.1:8252/v1/shop/apps/admin/orders")
    assert ctx_opt_in.verify_mode == ssl.CERT_NONE
    assert ctx_opt_in.check_hostname is False
