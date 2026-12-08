"""Tests for pack validation rules (AWP001-AWP005) in tools/check_packs.py and the real shelf."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from awpack.cli import PackRegistry  # noqa: E402


def _load_check_packs():
    path = REPO_ROOT / "tools" / "check_packs.py"
    spec = importlib.util.spec_from_file_location("awpack_check_packs_test", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_check_packs_self_test_passes():
    mod = _load_check_packs()
    assert mod.self_test() == 0


def test_shipped_shelf_passes_all_validation_rules():
    mod = _load_check_packs()
    packs_dir = REPO_ROOT / "packs"
    findings, judged = mod.judge(packs_dir)
    assert findings == [], f"Unexpected findings on shipped shelf: {findings}"
    assert judged >= 15

    reg = PackRegistry(packs_dir)
    count = reg.discover()
    assert count == judged
    assert reg.errors == []
    assert reg.provenance == "first-party"


def test_awp001_missing_pack_yaml(tmp_path):
    mod = _load_check_packs()
    packs = tmp_path / "packs"
    (packs / "empty_dir").mkdir(parents=True)
    findings, judged = mod.judge(packs)
    assert judged == 0
    assert any("AWP001" in f and "empty_dir" in f for f in findings)


def test_awp002_missing_fields_bad_status_and_id_mismatch(tmp_path):
    mod = _load_check_packs()
    packs = tmp_path / "packs"

    p1 = packs / "missing_fields"
    p1.mkdir(parents=True)
    (p1 / "pack.yaml").write_text("id: missing_fields\n", encoding="utf-8")

    p2 = packs / "bad_status"
    p2.mkdir(parents=True)
    (p2 / "pack.yaml").write_text(
        "id: bad_status\nversion: 1.0.0\nsummary: s\nstatus: experimental\n",
        encoding="utf-8",
    )

    p3 = packs / "dir_a"
    p3.mkdir(parents=True)
    (p3 / "pack.yaml").write_text(
        "id: dir_b\nversion: 1.0.0\nsummary: s\nstatus: preview\n"
        "runtime: awdk\ninstall: echo ok\n",
        encoding="utf-8",
    )

    findings, judged = mod.judge(packs)
    assert judged == 3
    assert any("AWP002" in f and "missing_fields" in f for f in findings)
    assert any("AWP002" in f and "bad_status" in f for f in findings)
    assert any("AWP002" in f and "must match the directory" in f for f in findings)


def test_awp003_and_awp004_internal_vs_offered(tmp_path):
    mod = _load_check_packs()
    packs = tmp_path / "packs"

    # AWP003: internal without reason
    p_int_bad = packs / "int_bad"
    p_int_bad.mkdir(parents=True)
    (p_int_bad / "pack.yaml").write_text(
        "id: int_bad\nversion: 1.0.0\nsummary: s\nstatus: internal\n",
        encoding="utf-8",
    )

    # Valid internal with reason (must NOT trigger AWP003 or AWP004)
    p_int_ok = packs / "int_ok"
    p_int_ok.mkdir(parents=True)
    (p_int_ok / "pack.yaml").write_text(
        "id: int_ok\nversion: 1.0.0\nsummary: s\nstatus: internal\nreason: private customer\n",
        encoding="utf-8",
    )

    # AWP004: published without install/runtime
    p_pub_bad = packs / "pub_bad"
    p_pub_bad.mkdir(parents=True)
    (p_pub_bad / "pack.yaml").write_text(
        "id: pub_bad\nversion: 1.0.0\nsummary: s\nstatus: published\n",
        encoding="utf-8",
    )

    findings, _ = mod.judge(packs)
    assert any("AWP003" in f and "int_bad" in f for f in findings)
    assert not any("int_ok" in f for f in findings)
    assert any("AWP004" in f and "pub_bad" in f for f in findings)


def test_awp005_unbound_and_bound_tools(tmp_path):
    mod = _load_check_packs()
    mod._SOURCE_CACHE.clear()

    packs = tmp_path / "packs"
    p = packs / "toolpack"
    p.mkdir(parents=True)
    (p / "pack.yaml").write_text(
        "id: toolpack\nversion: 1.0.0\nsummary: s\nstatus: preview\n"
        "runtime: awdk\ninstall: echo ok\n"
        "tools:\n  - runtime_fn\n  - pack_async_fn\n  - missing_fn\n",
        encoding="utf-8",
    )
    (p / "local_tools.py").write_text(
        "async def pack_async_fn():\n    return True\n",
        encoding="utf-8",
    )

    runtime_src = tmp_path / "runtime"
    runtime_src.mkdir()
    (runtime_src / "rt.py").write_text("def runtime_fn():\n    return 1\n", encoding="utf-8")

    # Without runtime_src, AWP005 does not fire
    assert [f for f in mod.judge(packs)[0] if "AWP005" in f] == []

    # With runtime_src, only missing_fn fires
    f5 = [f for f in mod.judge(packs, runtime_src)[0] if "AWP005" in f]
    assert len(f5) == 1 and "missing_fn" in f5[0]


def test_check_packs_fallback_parser_without_pyyaml(monkeypatch):
    mod = _load_check_packs()
    monkeypatch.setattr(mod, "yaml", None)
    parsed = mod._load_manifest(
        "id: demo\nversion: 1.0.0\nstatus: published\n"
        "summary: >-\n  first line\n  second line\n"
        "tools:\n  - a\n  - b\n"
    )
    assert parsed["id"] == "demo"
    assert parsed["summary"] == "first line second line"
    assert parsed["tools"] == ["a", "b"]
