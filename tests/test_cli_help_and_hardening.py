"""Regression tests for awpack --help, version sync, dispatch, and symlink safety."""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import awpack  # noqa: E402
from awpack import cli  # noqa: E402


def _make_shelf(tmp_path: Path) -> Path:
    shelf = tmp_path / "shelf"
    pack_dir = shelf / "alpha"
    pack_dir.mkdir(parents=True)
    (pack_dir / "pack.yaml").write_text(
        "id: alpha\nversion: 1.0.0\nsummary: test pack\nstatus: preview\nneeds: []\n",
        encoding="utf-8",
    )
    (pack_dir / "README.md").write_text("# Alpha\n", encoding="utf-8")
    return shelf


def test_help_flag_exits_zero_and_documents_shelf_and_repo_verbs() -> None:
    for flag in ("--help", "-h"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main([flag])
        assert rc == 0
        text = out.getvalue()
        assert "install" in text and "verify" in text and "remove" in text
        assert "subscribe" in text


def test_package_version_matches_pyproject() -> None:
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib  # type: ignore[no-redef]

    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert awpack.__version__ == data["project"]["version"]


def test_repo_list_flags_trigger_repo_dispatch() -> None:
    assert cli._wants_repo_dispatch(["list", "--kind", "model"]) is True
    assert cli._wants_repo_dispatch(["--config", "/tmp/x", "list"]) is True
    assert cli._wants_repo_dispatch(["list", "--json"]) is False
    assert cli._wants_repo_dispatch(["install", "alpha"]) is False


def test_verify_and_remove_refuse_symlinks(tmp_path: Path) -> None:
    shelf = _make_shelf(tmp_path)
    dest = tmp_path / "agents"
    assert (
        cli.main(["install", "alpha", "--dest", str(dest), "--unsafe-unsigned"], shelf=shelf) == 0
    )
    assert (
        cli.main(["verify", "alpha", "--dest", str(dest), "--unsafe-unsigned"], shelf=shelf) == 0
    )

    # Post-install planted symlink inside pack must fail verify
    secret = tmp_path / "secret.txt"
    secret.write_text("do-not-read", encoding="utf-8")
    (dest / "alpha" / "planted.txt").symlink_to(secret)

    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(
            ["verify", "alpha", "--dest", str(dest), "--unsafe-unsigned", "--json"],
            shelf=shelf,
        )
    assert rc == 1
    obj = json.loads(out.getvalue())
    assert obj["ok"] is False and "symlink" in obj["detail"].lower()

    # Symlinked install_dir must be refused by both verify and remove
    real_dir = tmp_path / "real_alpha"
    real_dir.mkdir()
    (real_dir / "pack.yaml").write_text("id: alpha\n", encoding="utf-8")
    dest2 = tmp_path / "agents2"
    dest2.mkdir()
    (dest2 / "alpha").symlink_to(real_dir, target_is_directory=True)

    for cmd in ("verify", "remove"):
        out2 = io.StringIO()
        err2 = io.StringIO()
        with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
            rc2 = cli.main([cmd, "alpha", "--dest", str(dest2), "--json"], shelf=shelf)
        assert rc2 == 1
        assert "symlink" in json.loads(out2.getvalue())["detail"].lower()
    assert (real_dir / "pack.yaml").is_file()
