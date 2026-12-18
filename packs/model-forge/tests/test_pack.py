"""Validation, loader, and HTTP contract tests for the model-forge first-party tool pack."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import util
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
import yaml

PACK_DIR = Path(__file__).resolve().parents[1]
PACKS_DIR = PACK_DIR.parent
AWPACK_ROOT = PACKS_DIR.parent
REPO_ROOT = AWPACK_ROOT.parent

for _p in (AWPACK_ROOT, REPO_ROOT / "awdk"):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

EXPECTED_TOOLS = (
    "forge_discover",
    "forge_xray",
    "forge_build",
    "forge_job_status",
    "forge_deploy",
    "forge_undeploy",
    "forge_list_deployments",
)


def _load_pack():
    spec = util.spec_from_file_location("model_forge_pack_test", PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _FakeForgeServer:
    def __init__(self) -> None:
        self.requests: List[Tuple[str, str, Any]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def __enter__(self) -> "_FakeForgeServer":
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _read_body(self) -> Any:
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0:
                    return None
                raw = self.rfile.read(length).decode("utf-8")
                return json.loads(raw)

            def _send(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                data = self._read_body()
                parent.requests.append(("POST", self.path, data))
                if self.path == "/api/forge/discover":
                    self._send(200, {
                        "query": data["query"],
                        "lane": data["lane"],
                        "candidates": [{"repo_id": "Qwen/Qwen3-4B", "estimated_ptq1_gib": 1.1}],
                    })
                elif self.path == "/api/forge/xray":
                    if data.get("lane") == "hosted_maas" and "AitherGale" in data.get("repo_id", ""):
                        self._send(403, {
                            "ok": False,
                            "error": "Model license forbids hosted_maas",
                            "license_verdict": "blocked_hosted_maas",
                        })
                        return
                    self._send(200, {
                        "repo_id": data["repo_id"],
                        "lane": data["lane"],
                        "h128_aligned": True,
                        "license_verdict": "allowed",
                    })
                elif self.path == "/api/forge/build":
                    self._send(200, {
                        "job_id": "job-forge-01",
                        "status": "queued",
                        "repo_id": data["repo_id"],
                        "profile": data["profile"],
                    })
                elif self.path == "/api/forge/deploy":
                    self._send(200, {
                        "slug": data["slug"],
                        "model_id": f"forge/{data['slug']}",
                        "port": data.get("port") or 10020,
                        "status": "running",
                    })
                else:
                    self._send(404, {"error": f"unknown route {self.path}"})

            def do_GET(self) -> None:  # noqa: N802
                parent.requests.append(("GET", self.path, None))
                if self.path == "/api/forge/jobs":
                    self._send(200, {"jobs": [{"job_id": "job-forge-01", "status": "running"}]})
                elif self.path == "/api/forge/jobs/job-forge-01":
                    self._send(200, {"job_id": "job-forge-01", "status": "completed"})
                elif self.path == "/api/forge/deployments":
                    self._send(200, {"deployments": [{"slug": "qwen-4b", "port": 10020}]})
                else:
                    self._send(404, {"error": "not found"})

            def do_DELETE(self) -> None:  # noqa: N802
                parent.requests.append(("DELETE", self.path, None))
                if self.path == "/api/forge/deployments/qwen-4b":
                    self._send(200, {"slug": "qwen-4b", "removed": True})
                else:
                    self._send(404, {"error": "deployment not found"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def test_pka_validate_dev_load_and_build(tmp_path: Path) -> None:
    from adk import pack_author

    rep = pack_author.validate(PACK_DIR, community=True)
    assert rep.ok, f"PKA findings: {[str(f) for f in rep.findings]}"
    rep_fp = pack_author.validate(PACK_DIR, community=False)
    assert rep_fp.ok, f"PKA first-party findings: {[str(f) for f in rep_fp.findings]}"

    dev = pack_author.dev_load(PACK_DIR)
    assert dev.ok, dev.error
    assert dev.registered == len(EXPECTED_TOOLS)
    assert set(dev.tool_names) == set(EXPECTED_TOOLS)

    built = pack_author.build(PACK_DIR, tmp_path / "dist")
    assert built.tarball.is_file()
    assert built.files >= 5


def test_shelf_and_pack_registry_discover_model_forge() -> None:
    from awpack.cli import PackRegistry

    shelf_yaml = yaml.safe_load((PACKS_DIR / "shelf.yaml").read_text(encoding="utf-8"))
    assert shelf_yaml["provenance"] == "first-party"
    assert "model-forge" in shelf_yaml["model_forge"]

    reg = PackRegistry(PACKS_DIR)
    reg.discover()
    assert not reg.errors, reg.errors
    manifest = reg.get("model-forge")
    assert manifest is not None
    assert manifest["id"] == "model-forge"
    assert set(manifest["tools"]) == set(EXPECTED_TOOLS)


def test_pack_registers_all_seven_tools() -> None:
    mod = _load_pack()
    registered: List[str] = []

    class _Reg:
        def register(self, fn: Any) -> None:
            registered.append(fn.__name__)

    count = mod.register(_Reg())
    assert count == 7
    assert sorted(registered) == sorted(EXPECTED_TOOLS)


def test_all_seven_tools_end_to_end_http(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_pack()
    with _FakeForgeServer() as srv:
        monkeypatch.setenv("AITHER_MODELFORGE_URL", srv.url)

        d = json.loads(asyncio.run(mod.forge_discover("qwen 4b", max_vram_gb=12.0, lane="sovereign_local", limit=3)))
        assert d["ok"] is True
        assert d["candidates"][0]["repo_id"] == "Qwen/Qwen3-4B"

        x_ok = json.loads(asyncio.run(mod.forge_xray("Aitherium/AitherGale-95B-PTQ1_0", lane="sovereign_local")))
        assert x_ok["ok"] is True and x_ok["h128_aligned"] is True

        x_blocked = json.loads(asyncio.run(mod.forge_xray("Aitherium/AitherGale-95B-PTQ1_0", lane="hosted_maas")))
        assert x_blocked["ok"] is False
        assert x_blocked["status_code"] == 403
        assert x_blocked["license_verdict"] == "blocked_hosted_maas"

        b = json.loads(asyncio.run(mod.forge_build(
            "Qwen/Qwen3-4B",
            profile="mixed_v3_hadamard",
            slug="qwen-4b",
            audio_graft=True,
            lora_dataset_path="/tmp/train.jsonl",
            lora_source="jsonl",
            compute_lane="local",
            target_lane="sovereign_local",
            auto_deploy=True,
            publish_hf=False,
            decision_card_id="d-123",
        )))
        assert b["ok"] is True and b["job_id"] == "job-forge-01"

        jobs_all = json.loads(asyncio.run(mod.forge_job_status()))
        assert jobs_all["ok"] is True and len(jobs_all["jobs"]) == 1

        job_one = json.loads(asyncio.run(mod.forge_job_status("job-forge-01")))
        assert job_one["ok"] is True and job_one["status"] == "completed"

        dep = json.loads(asyncio.run(mod.forge_deploy(
            slug="qwen-4b",
            gguf_path="/tmp/qwen-4b.gguf",
            mmproj_path="/tmp/mmproj.gguf",
            audio_proj_path="/tmp/audio.bin",
            whisper_gguf_path="/tmp/whisper.gguf",
            lora_path="/tmp/lora.gguf",
            port=10025,
            lane="sovereign_local",
            register_router=True,
        )))
        assert dep["ok"] is True and dep["model_id"] == "forge/qwen-4b" and dep["port"] == 10025

        listed = json.loads(asyncio.run(mod.forge_list_deployments()))
        assert listed["ok"] is True and listed["deployments"][0]["slug"] == "qwen-4b"

        undep = json.loads(asyncio.run(mod.forge_undeploy("qwen-4b")))
        assert undep["ok"] is True and undep["removed"] is True

        paths = [(m, p) for m, p, _ in srv.requests]
        assert paths == [
            ("POST", "/api/forge/discover"),
            ("POST", "/api/forge/xray"),
            ("POST", "/api/forge/xray"),
            ("POST", "/api/forge/build"),
            ("GET", "/api/forge/jobs"),
            ("GET", "/api/forge/jobs/job-forge-01"),
            ("POST", "/api/forge/deploy"),
            ("GET", "/api/forge/deployments"),
            ("DELETE", "/api/forge/deployments/qwen-4b"),
        ]


def test_offline_service_returns_structured_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_pack()
    closed_port = _unused_loopback_port()
    monkeypatch.setenv("AITHER_MODELFORGE_URL", f"http://127.0.0.1:{closed_port}")

    res = json.loads(asyncio.run(mod.forge_list_deployments()))
    assert res["ok"] is False
    assert res["hint"] == "Start aither-modelforge.service on :8242"
    assert res["error"]
