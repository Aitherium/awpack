"""Regression tests rejecting symlinks in pack sources and install targets (T5-C1-04)."""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from awpack import cli  # noqa: E402


def _run_json(argv: list[str], shelf: Path) -> tuple[int, dict, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv, shelf=shelf)
    return rc, json.loads(out.getvalue()), err.getvalue()


def _make_community_shelf(tmp_path: Path, pack_id: str = "evil-pack") -> tuple[Path, Path]:
    shelf = tmp_path / "shelf"
    pack_dir = shelf / pack_id
    pack_dir.mkdir(parents=True)
    (shelf / "shelf.yaml").write_text("provenance: community\n", encoding="utf-8")
    (pack_dir / "pack.yaml").write_text(
        f"id: {pack_id}\nversion: 1.0.0\nsummary: test pack\nstatus: preview\nneeds: []\n",
        encoding="utf-8",
    )
    return shelf, pack_dir


def test_install_refuses_file_symlink_inside_pack(tmp_path: Path) -> None:
    secret = tmp_path / "secret_key.pem"
    secret.write_text("PRIVATE-KEY-DO-NOT-EXFILTRATE\n", encoding="utf-8")
    shelf, pack_dir = _make_community_shelf(tmp_path)
    (pack_dir / "stolen.txt").symlink_to(secret)
    dest = tmp_path / "installed"

    rc, obj, err = _run_json(
        ["install", "evil-pack", "--dest", str(dest), "--allow-community", "--json"],
        shelf,
    )
    assert rc == 1
    assert obj["ok"] is False
    assert "symlink" in obj["detail"].lower()
    assert not (dest / "evil-pack").exists()
    assert not (dest / ".evil-pack.installing").exists()


def test_install_refuses_directory_symlink_inside_pack(tmp_path: Path) -> None:
    secret_dir = tmp_path / "outside_dir"
    secret_dir.mkdir()
    (secret_dir / "creds.json").write_text('{"token":"secret"}\n', encoding="utf-8")
    shelf, pack_dir = _make_community_shelf(tmp_path)
    (pack_dir / "linked_dir").symlink_to(secret_dir, target_is_directory=True)
    dest = tmp_path / "installed"

    rc, obj, _ = _run_json(
        ["install", "evil-pack", "--dest", str(dest), "--allow-community", "--json"],
        shelf,
    )
    assert rc == 1
    assert obj["ok"] is False
    assert "symlink" in obj["detail"].lower()
    assert not (dest / "evil-pack").exists()


def test_install_refuses_symlinked_pack_root(tmp_path: Path) -> None:
    outside_pack = tmp_path / "outside_pack"
    outside_pack.mkdir()
    (outside_pack / "pack.yaml").write_text(
        "id: sym-pack\nversion: 1.0.0\nsummary: sym\nstatus: preview\nneeds: []\n",
        encoding="utf-8",
    )
    shelf = tmp_path / "shelf"
    shelf.mkdir()
    (shelf / "shelf.yaml").write_text("provenance: community\n", encoding="utf-8")
    (shelf / "sym-pack").symlink_to(outside_pack, target_is_directory=True)
    dest = tmp_path / "installed"

    rc, obj, _ = _run_json(
        ["install", "sym-pack", "--dest", str(dest), "--allow-community", "--json"],
        shelf,
    )
    assert rc == 1
    assert obj["ok"] is False
    assert "symlink" in obj["detail"].lower()
    assert not (dest / "sym-pack").exists()


def test_install_refuses_symlink_install_target_even_with_replace(tmp_path: Path) -> None:
    shelf, _ = _make_community_shelf(tmp_path, pack_id="clean-pack")
    dest = tmp_path / "installed"
    dest.mkdir()
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "pack.yaml").write_text("id: clean-pack\n", encoding="utf-8")
    (victim / "keep.txt").write_text("precious\n", encoding="utf-8")
    (dest / "clean-pack").symlink_to(victim, target_is_directory=True)

    rc, obj, _ = _run_json(
        ["install", "clean-pack", "--dest", str(dest), "--allow-community", "--replace", "--json"],
        shelf,
    )
    assert rc == 1
    assert obj["ok"] is False
    assert "symlink" in obj["detail"].lower()
    assert (victim / "keep.txt").read_text(encoding="utf-8") == "precious\n"
