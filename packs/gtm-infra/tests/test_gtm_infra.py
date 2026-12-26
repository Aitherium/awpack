"""Unit tests for the first-party gtm-infra awpack."""

from __future__ import annotations

import importlib.util
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

PACK_DIR = Path(__file__).resolve().parents[1]
if str(PACK_DIR.parent) not in sys.path:
    sys.path.insert(0, str(PACK_DIR.parent))


def _load_pack():
    spec = importlib.util.spec_from_file_location("gtm_infra_pkg", PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gtm_infra_pkg"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_register_exposes_12_tools():
    mod = _load_pack()
    reg: dict[str, object] = {}
    count = mod.register(reg)
    assert count == 12
    assert "gtm_overview" in reg
    assert "gtm_create_workflow" in reg


def test_webhook_workflow_requires_decision_card():
    mod = _load_pack()
    res = mod.gtm_create_workflow(
        project="acme",
        name="Outbound Hook",
        trigger_event="contact.created",
        actions=[{"type": "emit_webhook", "url": "https://ops.example.com/hook"}],
        decision_card_approved=False,
    )
    assert res["ok"] is False
    assert res["status"] == "decision_card_required"


def test_slug_validation_and_live_loopback_roundtrip(monkeypatch, tmp_path):
    mod = _load_pack()
    bad = mod.gtm_overview("../escape")
    assert bad["ok"] is False

    seen: list[tuple[str, str, str]] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(("GET", self.path, self.headers.get("Authorization", "")))
            body = json.dumps({"ok": True, "counts": {"companies": 3}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return None

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setenv("OPENAW_TOKEN", "oaw_pat_test_12345678901234567890")
        out = mod.gtm_overview("acme-gtm", base_url=f"http://127.0.0.1:{port}")
        assert out["ok"] is True
        assert out["counts"]["companies"] == 3
        assert seen[0][0] == "GET"
        assert seen[0][1] == "/api/projects/acme-gtm/gtm/overview"
        assert seen[0][2].startswith("Bearer oaw_pat_test_")
    finally:
        srv.shutdown()
