"""Regression tests for installing, replacing, verifying, and removing packs from read-only shelves."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from awpack import cli  # noqa: E402


def _lock_tree_readonly(root: Path) -> None:
    """Apply 0555 to directories and 0444 (or 0555 if executable) to files, bottom-up."""
    entries = sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True)
    for p in entries:
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            continue
        if stat.S_ISDIR(st.st_mode):
            os.chmod(p, 0o555)
        elif stat.S_ISREG(st.st_mode):
            mode = 0o555 if (st.st_mode & stat.S_IXUSR) else 0o444
            os.chmod(p, mode)
    os.chmod(root, 0o555)


def _unlock_tree_writable(root: Path) -> None:
    """Restore owner r/w (+x on dirs) top-down so pytest tmp_path cleanup always succeeds."""
    if not root.exists():
        return
    cli._ensure_user_writable(root, ignore_errors=True)


def _run_json(argv: list[str], shelf: Path) -> tuple[int, dict, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv, shelf=shelf)
    return rc, json.loads(out.getvalue()), err.getvalue()


def _make_readonly_opencopilot_shelf(tmp_path: Path) -> Path:
    shelf = tmp_path / "ro_shelf"
    pack_dir = shelf / "opencopilot-dev"
    nested = pack_dir / "assets" / "sub"
    nested.mkdir(parents=True)
    (shelf / "shelf.yaml").write_text("provenance: first-party\n", encoding="utf-8")
    (pack_dir / "pack.yaml").write_text(
        "id: opencopilot-dev\n"
        "version: 0.2.0\n"
        "summary: OpenCopilot developer pack on immutable shelf\n"
        "status: preview\n"
        "install: echo installed\n"
        "needs: []\n",
        encoding="utf-8",
    )
    (pack_dir / "README.md").write_text("# opencopilot-dev\n", encoding="utf-8")
    (nested / "prompt.txt").write_text("nested read-only asset\n", encoding="utf-8")
    helper_script = pack_dir / "assets" / "run.sh"
    helper_script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    os.chmod(helper_script, 0o755)
    # Include a shipped install record to ensure unlink(missing_ok=True) works on RO copies too
    (pack_dir / cli.INSTALL_RECORD).write_text('{"sha256": "stale"}\n', encoding="utf-8")
    _lock_tree_readonly(shelf)
    return shelf


def test_readonly_shelf_install_verify_replace_and_remove_roundtrip(tmp_path: Path) -> None:
    """Installing via alias from a 0555/0444 shelf succeeds, writes .awpack-install.json, verifies, replaces, and removes."""
    shelf = _make_readonly_opencopilot_shelf(tmp_path)
    dest = tmp_path / "dest"
    try:
        # 1. Install via compatibility alias opencopilot.dev
        rc, obj, err = _run_json(
            ["install", "opencopilot.dev", "--dest", str(dest), "--json"], shelf
        )
        assert rc == 0, f"install failed: obj={obj} err={err!r}"
        assert obj["ok"] is True
        assert obj["id"] == "opencopilot-dev"
        assert len(obj["sha256"]) == 64

        installed = dest / "opencopilot-dev"
        assert installed.is_dir()
        assert (installed / cli.INSTALL_RECORD).is_file()
        assert not (dest / ".opencopilot-dev.installing").exists()

        # Verify installed dirs & files are user-writable and script kept +x
        assert os.lstat(installed).st_mode & stat.S_IWUSR
        assert os.lstat(installed / "assets" / "sub").st_mode & stat.S_IWUSR
        assert os.lstat(installed / "assets" / "sub" / "prompt.txt").st_mode & stat.S_IWUSR
        script_mode = os.lstat(installed / "assets" / "run.sh").st_mode
        assert script_mode & stat.S_IWUSR
        assert script_mode & stat.S_IXUSR

        # Source shelf stays untouched & read-only
        assert (os.lstat(shelf / "opencopilot-dev").st_mode & stat.S_IWUSR) == 0

        # 2. Verify installed pack hash matches exact content
        rc, vobj, err = _run_json(
            ["verify", "opencopilot.dev", "--dest", str(dest), "--json"], shelf
        )
        assert rc == 0, f"verify failed: vobj={vobj} err={err!r}"
        assert vobj["ok"] is True
        assert vobj["sha256"] == obj["sha256"]
        assert vobj["sha256"] == cli.tree_sha256(installed)

        # 3. Lock the existing installed tree read-only again, then --replace it
        _lock_tree_readonly(installed)
        rc, robj, err = _run_json(
            ["install", "opencopilot-dev", "--dest", str(dest), "--replace", "--json"], shelf
        )
        assert rc == 0, f"replace failed: robj={robj} err={err!r}"
        assert robj["ok"] is True
        assert not (dest / ".opencopilot-dev.installing").exists()
        assert not (dest / ".opencopilot-dev.replaced").exists()
        assert os.lstat(installed).st_mode & stat.S_IWUSR

        # Verify still passes after --replace
        rc, vobj2, _ = _run_json(
            ["verify", "opencopilot-dev", "--dest", str(dest), "--json"], shelf
        )
        assert rc == 0 and vobj2["sha256"] == obj["sha256"]

        # 4. Remove cleanly via alias
        rc, rmobj, err = _run_json(
            ["remove", "opencopilot.dev", "--dest", str(dest), "--json"], shelf
        )
        assert rc == 0, f"remove failed: rmobj={rmobj} err={err!r}"
        assert not installed.exists()
        assert not (dest / ".opencopilot-dev.removing").exists()
    finally:
        _unlock_tree_writable(shelf)
        _unlock_tree_writable(dest)


def test_mid_install_failure_on_readonly_tree_leaves_zero_zombie_installing_dir(tmp_path: Path) -> None:
    """If an error occurs right after copying a 0555/0444 pack, cleanup deletes tmp_dir completely."""
    shelf = _make_readonly_opencopilot_shelf(tmp_path)
    dest = tmp_path / "dest"
    try:
        # Case A: Failure before _ensure_user_writable runs (tmp_dir is still physically 0555/0444!)
        with mock.patch.object(cli, "_ensure_user_writable", side_effect=PermissionError("simulated chmod fail")):
            # Note: _rmtree_writable uses _ensure_user_writable internally, so restore the real
            # function inside _rmtree_writable? No: if _ensure_user_writable itself raises,
            # _rmtree_writable's onexc/_retry_after_chmod fallback MUST still chmod & delete tmp_dir!
            rc, obj, _ = _run_json(
                ["install", "opencopilot-dev", "--dest", str(dest), "--json"], shelf
            )
        assert rc == 1
        assert obj["ok"] is False
        assert "install failed" in obj["detail"]
        assert not (dest / ".opencopilot-dev.installing").exists(), "0555 zombie .installing dir leaked!"
        assert not (dest / "opencopilot-dev").exists()

        # Case B: Failure during tree_sha256 after copy on a --replace install restores previous copy
        rc, _, _ = _run_json(["install", "opencopilot-dev", "--dest", str(dest), "--json"], shelf)
        assert rc == 0
        with mock.patch.object(cli, "tree_sha256", side_effect=OSError("simulated hash IO error")):
            rc, obj, _ = _run_json(
                ["install", "opencopilot-dev", "--dest", str(dest), "--replace", "--json"], shelf
            )
        assert rc == 1
        assert obj["ok"] is False
        assert not (dest / ".opencopilot-dev.installing").exists()
        assert (dest / "opencopilot-dev" / "pack.yaml").is_file()
    finally:
        _unlock_tree_writable(shelf)
        _unlock_tree_writable(dest)


def test_remove_succeeds_when_installed_pack_files_and_subdirs_are_readonly(tmp_path: Path) -> None:
    """awpack remove deletes an installed pack even if its files and subdirectories are 0555/0444."""
    shelf = _make_readonly_opencopilot_shelf(tmp_path)
    dest = tmp_path / "dest"
    try:
        rc, _, err = _run_json(["install", "opencopilot-dev", "--dest", str(dest), "--json"], shelf)
        assert rc == 0, err
        installed = dest / "opencopilot-dev"
        _lock_tree_readonly(installed)
        assert (os.lstat(installed).st_mode & stat.S_IWUSR) == 0
        assert (os.lstat(installed / "assets" / "sub").st_mode & stat.S_IWUSR) == 0
        assert (os.lstat(installed / "assets" / "sub" / "prompt.txt").st_mode & stat.S_IWUSR) == 0

        rc, obj, err = _run_json(["remove", "opencopilot-dev", "--dest", str(dest), "--json"], shelf)
        assert rc == 0, f"remove on RO installed pack failed: obj={obj} err={err!r}"
        assert obj["ok"] is True
        assert not installed.exists()
        assert not (dest / ".opencopilot-dev.removing").exists()
    finally:
        _unlock_tree_writable(shelf)
        _unlock_tree_writable(dest)


def test_ensure_user_writable_and_rmtree_never_follow_symlinks(tmp_path: Path) -> None:
    """Symlinks pointing outside a pack tree must never have their targets chmodded or deleted."""
    external_dir = tmp_path / "external_ro_dir"
    external_dir.mkdir()
    external_file = tmp_path / "external_ro_file.txt"
    external_file.write_text("immutable outside target\n", encoding="utf-8")
    (external_dir / "keep.txt").write_text("keep\n", encoding="utf-8")

    tree = tmp_path / "tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "sub" / "local.txt").write_text("local\n", encoding="utf-8")
    os.symlink(external_file, tree / "link_to_file")
    os.symlink(external_dir, tree / "sub" / "link_to_dir")

    try:
        os.chmod(external_file, 0o444)
        _lock_tree_readonly(external_dir)
        _lock_tree_readonly(tree)

        cli._ensure_user_writable(tree)
        # Local files/dirs became writable
        assert os.lstat(tree).st_mode & stat.S_IWUSR
        assert os.lstat(tree / "sub" / "local.txt").st_mode & stat.S_IWUSR
        # External symlink targets remain strictly read-only
        assert stat.S_IMODE(os.lstat(external_file).st_mode) == 0o444
        assert stat.S_IMODE(os.lstat(external_dir).st_mode) == 0o555

        cli._rmtree_writable(tree)
        assert not tree.exists()
        # External symlink targets still exist and remain untouched
        assert external_file.is_file()
        assert (external_dir / "keep.txt").is_file()
        assert stat.S_IMODE(os.lstat(external_file).st_mode) == 0o444
        assert stat.S_IMODE(os.lstat(external_dir).st_mode) == 0o555
    finally:
        if external_file.exists():
            os.chmod(external_file, 0o644)
        _unlock_tree_writable(external_dir)
        _unlock_tree_writable(tree)
