"""Unit tests for the first-party sovereign-provision awpack."""

from __future__ import annotations

import importlib.util
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

PACK_DIR = Path(__file__).resolve().parents[1]


def _load_pack():
    spec = importlib.util.spec_from_file_location("sov_prov_pkg", PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["sov_prov_pkg"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_register_exposes_4_tools():
    mod = _load_pack()
    reg: dict[str, object] = {}
    assert mod.register(reg) == 4
    assert "sovereign_plan_instance" in reg
    assert "sovereign_deploy_instance" in reg


def test_deploy_fails_closed_without_decision_card():
    mod = _load_pack()
    out = mod.sovereign_deploy_instance(
        tenant_slug="acme-hq",
        edition="uprizeos_enterprise",
        decision_card_approved=False,
    )
    assert out["ok"] is False
    assert out["status"] == "decision_card_required"


def test_health_verify_roundtrip():
    mod = _load_pack()

    class _H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"ok": True, "mode": "enterprise_selfhost"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return None

    srv = HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        res = mod.sovereign_verify_instance_health(f"http://127.0.0.1:{port}")
        assert res["ok"] is True
        assert res["health"]["mode"] == "enterprise_selfhost"
    finally:
        srv.shutdown()
