"""Unit and integration tests for the packs/microsec_playbook autonomous setup ToolPack."""

from __future__ import annotations

import hashlib
import json
from importlib import util
from pathlib import Path

import yaml
from adk import pack_author

PACK_DIR = Path(__file__).resolve().parents[1]


def _load_tools():
    spec = util.spec_from_file_location("microsec_playbook_tools_test", PACK_DIR / "tools.py")
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def test_pka_validate_dev_load_playbook_yaml_and_skill_frontmatter(tmp_path: Path) -> None:
    rep = pack_author.validate(PACK_DIR, community=True)
    assert rep.ok, f"PKA findings: {rep.findings}"

    dev = pack_author.dev_load(PACK_DIR)
    assert dev.ok, dev.error
    assert set(dev.tool_names) == {
        "microsec_playbook_preflight",
        "microsec_playbook_build_runtime",
        "microsec_playbook_bootstrap_soc",
        "microsec_playbook_verify_e2e",
        "microsec_playbook_stage_hf",
    }

    pb = yaml.safe_load((PACK_DIR / "playbook.yaml").read_text(encoding="utf-8"))
    assert pb["name"] == "awzeal_microsec_autonomous_setup"
    assert len(pb["steps"]) == 5

    skill_text = (PACK_DIR / "SKILL.md").read_text(encoding="utf-8")
    assert skill_text.startswith("---\n")
    fm = yaml.safe_load(skill_text.split("---\n", 2)[1])
    assert fm["name"] == "awzeal-microsec-playbook"
    assert fm["description"]

    built = pack_author.build(PACK_DIR, tmp_path / "dist")
    assert built.tarball.is_file()
    assert built.files >= 7


def test_build_runtime_compiles_zero_libc_elf_and_wasm_with_sha256_parity(tmp_path: Path) -> None:
    import shutil
    import pytest

    tools = _load_tools()
    if tools._find_source_c() is None or not shutil.which("clang") or not shutil.which("wasm-ld"):
        pytest.skip("awzeal_microsec.c source or clang/wasm-ld toolchain not available in this environment")
    res = json.loads(tools.microsec_playbook_build_runtime(output_dir=str(tmp_path / "build")))
    assert res["ok"] is True, res
    assert res["elf"]["elf64_static_zero_libc"] is True
    assert res["elf"]["has_pt_interp"] is False
    assert res["elf"]["has_pt_dynamic"] is False
    assert res["elf"]["bytes"] == 14856
    assert res["wasm"]["wasm_magic_ok"] is True
    assert res["wasm"]["bytes"] == 13466
    assert res["parity"]["elf_ok"] is True
    assert res["parity"]["python_sha256_match"] is True
    if res["parity"]["wasm_ok"] is not None:
        assert res["parity"]["elf_wasm_match"] is True


def test_bootstrap_refuses_prod_and_stage_hf_enforces_bytes_sha_secrets_and_b2_gate(
    tmp_path: Path,
) -> None:
    tools = _load_tools()

    # Bootstrap MUST refuse prod mutation autonomously
    prod_blocked = json.loads(tools.microsec_playbook_bootstrap_soc(include_prod=True))
    assert prod_blocked["ok"] is False
    assert prod_blocked["status"] == "awaiting_prod_approval"
    assert prod_blocked["prod_mutated"] is False

    # Construct a valid HF staging directory
    sdir = tmp_path / "hf_stage"
    sdir.mkdir()
    artifact = sdir / "awzeal_microsec.bin"
    artifact.write_bytes(b"deterministic-zero-libc-payload")
    art_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()

    (sdir / "README.md").write_text(
        "---\nlicense: apache-2.0\ntags:\n  - security\n  - zero-libc\n---\n\n"
        "# Awzeal MicroSec\n\nSingle-agent B=1 decode: 42.5 tok/s, TTFT 2.82s.\n",
        encoding="utf-8",
    )
    (sdir / "ANNOUNCEMENT_POST.md").write_text("# Release Announcement\n", encoding="utf-8")
    (sdir / "SKILL.md").write_text("---\nname: awzeal-microsec-playbook\ndescription: test\n---\n", encoding="utf-8")
    (sdir / "release_manifest.json").write_text(
        json.dumps({"artifacts": [{"path": str(artifact), "bytes": len(artifact.read_bytes()), "sha256": art_sha}]}),
        encoding="utf-8",
    )

    ok_res = json.loads(tools.microsec_playbook_stage_hf(staging_dir=str(sdir)))
    assert ok_res["ok"] is True, ok_res
    assert ok_res["b2_gate"]["upload_executed"] is False
    assert ok_res["artifact_checks_passed"] == 1

    # B2 gate MUST fail closed if execute_upload=True lacks explicit approval card & confirmation
    b2_blocked = json.loads(
        tools.microsec_playbook_stage_hf(staging_dir=str(sdir), execute_upload=True, b2_approved=True)
    )
    assert b2_blocked["ok"] is False
    assert b2_blocked["b2_gate"]["status"] == "blocked_b2_approval_required"
    assert b2_blocked["b2_gate"]["upload_executed"] is False

    # 1-byte artifact drift MUST fail closed
    artifact.write_bytes(b"deterministic-zero-libc-payloaX")
    drift_res = json.loads(tools.microsec_playbook_stage_hf(staging_dir=str(sdir)))
    assert drift_res["ok"] is False
    assert any("sha256 mismatch" in e for e in drift_res["errors"])

    # Secret-shaped token in staging dir MUST fail closed (without echoing token)
    artifact.write_bytes(b"deterministic-zero-libc-payload")
    fake_tok = "hf_" + "A" * 28
    (sdir / "ANNOUNCEMENT_POST.md").write_text(f"leak={fake_tok}\n", encoding="utf-8")
    sec_res = json.loads(tools.microsec_playbook_stage_hf(staging_dir=str(sdir)))
    assert sec_res["ok"] is False
    assert len(sec_res["secret_findings"]) == 1
    assert fake_tok not in json.dumps(sec_res)


def test_preflight_never_false_greens_when_primary_remote_lanes_down() -> None:
    """Regression test for P0-1 (#82): dead primary remote lanes MUST fail preflight
    and surface explicit degraded lane warnings/gaps even when local failover is up."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _MockLLM(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            if self.path == "/health":
                body = json.dumps({"status": "ok", "engine": "awzeal-qwen4-v2", "model": "aitherzeal-35b"}).encode()
            elif self.path == "/v1/models":
                body = json.dumps({"data": [{"id": "aitherzeal-35b"}]}).encode()
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({
                "choices": [{"message": {"role": "assistant", "content": "OK"}}],
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _MockLLM)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        tools = _load_tools()
        # Case A: Both primary remote lanes dead, local failover healthy -> MUST NOT false-green!
        degraded_lanes = json.dumps([
            {"name": "remote_primary_aitherzeal", "url": "http://127.0.0.1:1/health", "role": "primary_remote"},
            {"name": "remote_primary_qwen4_v2", "url": "http://127.0.0.1:1/health", "role": "primary_remote"},
            {"name": "local_awzeal", "url": f"http://127.0.0.1:{port}/health", "role": "local_failover"},
        ])
        pre = json.loads(tools.microsec_playbook_preflight(llm_lanes_json=degraded_lanes))
        inf = pre["checks"]["inference_lanes"]
        assert pre["ok"] is False
        assert pre["degraded"] is True
        assert inf["ok"] is False
        assert inf["spark_primary_ok"] is False
        assert inf["failover_active"] is True
        assert inf["status"] == "degraded_spark_down_failover_active"
        assert "remote_primary_aitherzeal" in inf["down_lanes"]
        assert "remote_primary_qwen4_v2" in inf["down_lanes"]
        assert any("Primary remote inference" in g for g in pre["gaps"])
        assert any("Primary remote inference" in w for w in pre["warnings"])
        # ShadowBroker is optional and cleanly skipped when AITHER_SHADOWBROKER_URL is unset
        assert pre["checks"]["shadowbroker"]["ok"] is True
        assert pre["checks"]["shadowbroker"]["skipped"] is True

        # Case B: Live Tier-2 completion probe with dead primary runs on failover, measures latency,
        # and still fails closed when require_spark_primary=True
        e2e_deg, e2e_warn, e2e_gaps = tools._probe_inference_lanes(
            degraded_lanes, run_completion_probe=True, require_spark_primary=True
        )
        assert e2e_deg["ok"] is False
        assert e2e_deg["live_probe"]["ok"] is True
        assert e2e_deg["live_probe"]["failover_used"] is True
        assert e2e_deg["live_probe"]["completion_latency_ms"] >= 0.0
        assert e2e_deg["live_probe"]["response_preview"] == "OK"
        assert e2e_warn and e2e_gaps

        # Case C: All lanes healthy -> ok=True, degraded=False, live completion probe passes
        healthy_lanes = json.dumps([
            {"name": "remote_primary_aitherzeal", "url": f"http://127.0.0.1:{port}/health", "role": "primary_remote"},
            {"name": "remote_primary_qwen4_v2", "url": f"http://127.0.0.1:{port}/health", "role": "primary_remote"},
            {"name": "local_awzeal", "url": f"http://127.0.0.1:{port}/health", "role": "local_failover"},
        ])
        t2_ok, t2_warn, t2_gaps = tools._probe_inference_lanes(
            healthy_lanes, run_completion_probe=True, require_spark_primary=True
        )
        assert t2_ok["ok"] is True
        assert t2_ok["degraded"] is False
        assert t2_ok["status"] == "healthy"
        assert t2_ok["live_probe"]["ok"] is True
        assert t2_ok["live_probe"]["failover_used"] is False
        assert not t2_warn and not t2_gaps
    finally:
        srv.shutdown()
        srv.server_close()


def test_verify_e2e_skips_shadowbroker_cleanly_when_unconfigured(monkeypatch) -> None:
    """AWPACK-06: verify_e2e must skip ShadowBroker cleanly when AITHER_SHADOWBROKER_URL is unset."""
    monkeypatch.delenv("AITHER_SHADOWBROKER_URL", raising=False)
    tools = _load_tools()
    res = json.loads(
        tools.microsec_playbook_verify_e2e(
            threat_feed_url="http://127.0.0.1:1",
            elf_path="/nonexistent/awzeal_microsec",
            policy_dir="/nonexistent/policy",
            llm_lanes_json=json.dumps([{"name": "local_awzeal", "url": "http://127.0.0.1:1/health", "role": "local"}]),
        )
    )
    sb_gate = res["gates"]["shadowbroker_live_200"]
    assert sb_gate["ok"] is True
    assert sb_gate["skipped"] is True
    assert not any("ShadowBroker" in e for e in res["errors"])
