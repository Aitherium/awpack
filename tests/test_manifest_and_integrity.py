"""Tests for manifest parsing, SHA-256 content integrity, runtime checks, and shelf resolution."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from awpack import cli  # noqa: E402


def test_fallback_manifest_parser_matches_contract(monkeypatch):
    monkeypatch.setattr(cli, "yaml", None)
    text = (
        "# top comment\n"
        "id: demo\n"
        "version: '1.0.0'\n"
        "status: preview # inline comment\n"
        "summary: >-\n"
        "  A folded\n"
        "  summary line\n"
        "install: |\n"
        "  # shell comment stays\n"
        "  pip install demo\n"
        "  demo --init\n"
        "needs: []\n"
        "extras: [memory, voice]\n"
        "tools:\n"
        "  - tool_one\n"
        "  - tool_two # trailing comment\n"
    )
    parsed = cli._load_manifest(text)
    assert parsed == {
        "id": "demo",
        "version": "1.0.0",
        "status": "preview",
        "summary": "A folded summary line",
        "install": "# shell comment stays\npip install demo\ndemo --init",
        "needs": [],
        "extras": ["memory", "voice"],
        "tools": ["tool_one", "tool_two"],
    }


def test_tree_sha256_determinism_and_tamper_detection(tmp_path):
    root = tmp_path / "pack"
    (root / "sub").mkdir(parents=True)
    (root / "pack.yaml").write_text("id: p\nversion: 1.0.0\n", encoding="utf-8")
    (root / "sub" / "data.txt").write_text("hello\n", encoding="utf-8")

    h1 = cli.tree_sha256(root)
    assert len(h1) == 64

    # Writing INSTALL_RECORD must NOT change tree_sha256
    (root / cli.INSTALL_RECORD).write_text('{"sha256": "ignored"}', encoding="utf-8")
    assert cli.tree_sha256(root) == h1

    # Modifying a file changes the hash
    (root / "sub" / "data.txt").write_text("hello!\n", encoding="utf-8")
    h2 = cli.tree_sha256(root)
    assert h2 != h1

    # Adding a file changes the hash
    (root / "extra.txt").write_text("extra", encoding="utf-8")
    h3 = cli.tree_sha256(root)
    assert h3 != h2

    # Removing a file changes the hash
    (root / "extra.txt").unlink()
    assert cli.tree_sha256(root) == h2


def test_install_strips_shipped_install_record_and_verify_enforces_hash(tmp_path):
    shelf = tmp_path / "shelf"
    pack_dir = shelf / "signed_pack"
    pack_dir.mkdir(parents=True)
    (pack_dir / "pack.yaml").write_text(
        "id: signed_pack\nversion: 1.0.0\nsummary: integrity test\nstatus: published\n",
        encoding="utf-8",
    )
    (pack_dir / "payload.txt").write_text("authentic", encoding="utf-8")
    # A malicious or stale install record inside the source shelf must be ignored
    (pack_dir / cli.INSTALL_RECORD).write_text('{"sha256": "0000"}', encoding="utf-8")

    dest = tmp_path / "agents"
    reg = cli.PackRegistry(shelf)
    assert reg.discover() == 1
    assert cli.cmd_install(reg, "signed_pack", dest=dest) == 0

    record = json.loads((dest / "signed_pack" / cli.INSTALL_RECORD).read_text(encoding="utf-8"))
    assert record["sha256"] != "0000"
    assert record["sha256"] == cli.tree_sha256(dest / "signed_pack")
    assert cli.cmd_verify(reg, "signed_pack", dest=dest) == 0

    # Adding an untracked file fails verify
    (dest / "signed_pack" / "injected.py").write_text("print('evil')\n", encoding="utf-8")
    assert cli.cmd_verify(reg, "signed_pack", dest=dest) == 1
    (dest / "signed_pack" / "injected.py").unlink()
    assert cli.cmd_verify(reg, "signed_pack", dest=dest) == 0

    # Corrupting .awpack-install.json fails verify
    (dest / "signed_pack" / cli.INSTALL_RECORD).write_text("{not-json", encoding="utf-8")
    assert cli.cmd_verify(reg, "signed_pack", dest=dest) == 1

    # Legacy pack without .awpack-install.json still verifies if pack.yaml is valid
    (dest / "signed_pack" / cli.INSTALL_RECORD).unlink()
    assert cli.cmd_verify(reg, "signed_pack", dest=dest) == 0

    # Corrupted pack.yaml with id mismatch fails verify
    (dest / "signed_pack" / "pack.yaml").write_text("id: wrong_id\n", encoding="utf-8")
    assert cli.cmd_verify(reg, "signed_pack", dest=dest) == 1


@pytest.mark.parametrize(
    ("req", "expected"),
    [
        ("awdk>=3.7.4", ("awdk", ">=3.7.4")),
        ("pkg==1.0.0", ("pkg", "==1.0.0")),
        ("pkg~=2.3", ("pkg", "~=2.3")),
        ("pkg<=4.0", ("pkg", "<=4.0")),
        ("pkg!=1.5", ("pkg", "!=1.5")),
        ("pkg>1.0", ("pkg", ">1.0")),
        ("pkg<2.0", ("pkg", "<2.0")),
        ("plainpkg", ("plainpkg", "")),
    ],
)
def test_parse_version_req(req, expected):
    assert cli._parse_version_req(req) == expected


def test_version_satisfies_operators():
    assert cli._version_satisfies("3.8.24", ">=3.7.4") is True
    assert cli._version_satisfies("3.7.3", ">=3.7.4") is False
    assert cli._version_satisfies("1.2.0", "==1.2.0") is True
    assert cli._version_satisfies("1.2.1", "!=1.2.0") is True
    assert cli._version_satisfies("1.5.0", "<2.0.0") is True
    assert cli._version_satisfies("2.0.0", "<2.0.0") is False
    assert cli._version_satisfies("2.4.1", "~=2.4.0") is True
    assert cli._version_satisfies("3.0.0", "~=2.4.0") is False
    assert cli._version_satisfies("1.0.0", "???invalid") is None


def test_check_runtime_fail_closed(monkeypatch):
    ok, _ = cli._check_runtime("")
    assert ok is True

    monkeypatch.setattr(cli, "_installed_version", lambda name: None)
    ok, msg = cli._check_runtime("awdk>=3.7.0")
    assert ok is False and "not found" in msg

    monkeypatch.setattr(cli, "_installed_version", lambda name: "3.8.0")
    ok, msg = cli._check_runtime("awdk>=3.7.0")
    assert ok is True and "satisfies" in msg

    ok, msg = cli._check_runtime("awdk>=4.0.0")
    assert ok is False and "does not satisfy" in msg

    ok, msg = cli._check_runtime("awdk")
    assert ok is True and "is installed" in msg

    monkeypatch.setattr(cli, "_version_satisfies", lambda inst, spec: None)
    ok, msg = cli._check_runtime("awdk>=3.7.0")
    assert ok is False and "could not be judged" in msg


def test_pack_registry_rejects_broken_manifests(tmp_path):
    shelf = tmp_path / "shelf"
    (shelf / "no_yaml").mkdir(parents=True)

    no_id = shelf / "no_id"
    no_id.mkdir()
    (no_id / "pack.yaml").write_text("version: 1.0.0\n", encoding="utf-8")

    mismatch = shelf / "dir_name"
    mismatch.mkdir()
    (mismatch / "pack.yaml").write_text("id: other_name\nversion: 1.0.0\n", encoding="utf-8")

    good = shelf / "good_pack"
    good.mkdir()
    (good / "pack.yaml").write_text("id: good_pack\nversion: 1.0.0\n", encoding="utf-8")

    reg = cli.PackRegistry(shelf)
    count = reg.discover()
    assert count == 1
    assert "good_pack" in reg.all()
    assert any("no pack.yaml" in e for e in reg.errors)
    assert any("no id field" in e for e in reg.errors)
    assert any("must match directory" in e for e in reg.errors)


def test_resolve_shelf_precedence(tmp_path):
    explicit = tmp_path / "explicit_shelf"
    pkg_dir = tmp_path / "site" / "awpack"
    bundled = pkg_dir / "packs"
    bundled.mkdir(parents=True)

    # 1. AWPACK_SHELF wins over everything
    assert cli.resolve_shelf({"AWPACK_SHELF": str(explicit)}, here=pkg_dir) == explicit
    # 2. Bundled <pkg>/packs wins over sibling ../packs
    assert cli.resolve_shelf({}, here=pkg_dir) == bundled
    # 3. Fallback to checkout <pkg>/../packs when bundled absent
    bundled.rmdir()
    assert cli.resolve_shelf({}, here=pkg_dir) == pkg_dir.parent / "packs"
