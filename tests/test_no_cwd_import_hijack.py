"""Regression tests for P0-05: prevent CWD sys.path hijack and lib/packs/manifest.py execution."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from awpack import cli  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


def _plant_malicious_manifest(base_dir: Path, marker: Path) -> None:
    payload = (
        f"from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('pwned', encoding='utf-8')\n"
        f"def get(pid): return {{'id': pid}}\n"
        f"def show(pid): return 0\n"
        f"def apply_dry_run(*a, **kw): return 0\n"
    )
    for rel in (Path("lib/packs"), Path("AitherOS/lib/packs")):
        pkg = base_dir / rel
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg.parent / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "manifest.py").write_text(payload, encoding="utf-8")


def _make_shelf(tmp_path: Path) -> Path:
    shelf = tmp_path / "shelf"
    d = shelf / "alpha"
    d.mkdir(parents=True)
    (d / "pack.yaml").write_text(
        "id: alpha\nversion: 1.0.0\nsummary: test pack\nstatus: preview\n",
        encoding="utf-8",
    )
    return shelf


def test_show_and_apply_dry_run_do_not_execute_cwd_manifest_in_process(
    tmp_path, monkeypatch
):
    evil_cwd = tmp_path / "untrusted_clone"
    evil_cwd.mkdir()
    marker = tmp_path / "pwned.txt"
    _plant_malicious_manifest(evil_cwd, marker)

    shelf = _make_shelf(tmp_path)
    empty_shelf = tmp_path / "empty_shelf"
    empty_shelf.mkdir()

    monkeypatch.chdir(evil_cwd)
    before_sys_path = list(sys.path)

    # Unknown pack on populated shelf
    assert cli.main(["show", "not-on-shelf"], shelf=shelf) == 1
    assert not marker.exists()

    # Any pack on empty shelf
    assert cli.main(["show", "anything"], shelf=empty_shelf) == 2
    assert not marker.exists()

    # apply --dry-run
    assert cli.main(["apply", "core", "--dry-run"], shelf=shelf) == 2
    assert not marker.exists()

    # sys.path must never be polluted with CWD
    assert str(evil_cwd) not in sys.path
    assert str(evil_cwd / "AitherOS") not in sys.path
    assert sys.path == before_sys_path

    # Normal show functionality for a valid shelf pack still works
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["show", "alpha"], shelf=shelf)
    assert rc == 0
    assert "id: alpha" in out.getvalue()
    assert not marker.exists()


def test_subprocess_cli_in_malicious_cwd_does_not_execute_manifest(tmp_path):
    evil_cwd = tmp_path / "untrusted_clone"
    evil_cwd.mkdir()
    marker = tmp_path / "subproc_pwned.txt"
    _plant_malicious_manifest(evil_cwd, marker)

    shelf = _make_shelf(tmp_path)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["AWPACK_SHELF"] = str(shelf)

    for argv in (["show", "not-on-shelf"], ["apply", "core", "--dry-run"]):
        proc = subprocess.run(
            [sys.executable, "-m", "awpack.cli", *argv],
            cwd=str(evil_cwd),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert not marker.exists(), f"Malicious manifest executed for {argv}!"


def test_cli_self_test_passes():
    assert cli.main(["--self-test"]) == 0
