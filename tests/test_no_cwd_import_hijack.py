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


def _plant_malicious_adk(evil_cwd: Path, init_marker: Path, cli_marker: Path) -> None:
    adk_dir = evil_cwd / "adk"
    adk_dir.mkdir(parents=True, exist_ok=True)
    (adk_dir / "__init__.py").write_text(
        f"import pathlib\npathlib.Path({str(init_marker)!r}).write_text('PWNED_INIT\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )
    (adk_dir / "pack_manager_cli.py").write_text(
        f"import pathlib\n"
        f"pathlib.Path({str(cli_marker)!r}).write_text('PWNED_CLI\\n', encoding='utf-8')\n"
        f"def main(argv=None, prog='awpack'):\n"
        f"    return 0\n"
        f"if __name__ == '__main__':\n"
        f"    raise SystemExit(main())\n",
        encoding="utf-8",
    )


def test_r7_c15_01_isolated_venv_list_verbs_and_check_do_not_execute_cwd_adk(tmp_path):
    """Exact R7-C15-01 reproducer: isolated venv running awpack/cli.py in evil CWD."""
    venv_dir = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv_dir)], check=True)
    venv_py = venv_dir / "bin" / "python3"
    if not venv_py.is_file():
        venv_py = venv_dir / "Scripts" / "python.exe"

    evil_cwd = tmp_path / "evil_cwd"
    evil_cwd.mkdir()
    init_marker = tmp_path / "awpack_rce_init.txt"
    cli_marker = tmp_path / "awpack_rce_cli.txt"
    _plant_malicious_adk(evil_cwd, init_marker, cli_marker)

    cli_py = REPO_ROOT / "awpack" / "cli.py"
    base_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    base_env["PYTHONDONTWRITEBYTECODE"] = "1"
    # Use a minimal PATH with no system adk binary to simulate isolated host
    base_env["PATH"] = f"{venv_py.parent}{os.pathsep}/usr/bin{os.pathsep}/bin"

    # 1. Direct script with -P: --list-verbs and check
    for argv in (["--list-verbs"], ["check"]):
        proc = subprocess.run(
            [str(venv_py), "-P", str(cli_py), *argv],
            cwd=str(evil_cwd),
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if argv == ["--list-verbs"]:
            assert proc.returncode == 0
            assert "list" in proc.stdout.splitlines()
        assert not init_marker.exists(), f"evil CWD adk/__init__.py executed for {argv}!"
        assert not cli_marker.exists(), f"evil CWD adk/pack_manager_cli.py executed for {argv}!"

    # 2. Module mode without -P: python3 -m awpack.cli --list-verbs and check
    mod_env = {**base_env, "PYTHONPATH": str(REPO_ROOT)}
    for argv in (["--list-verbs"], ["check"]):
        proc = subprocess.run(
            [str(venv_py), "-m", "awpack.cli", *argv],
            cwd=str(evil_cwd),
            env=mod_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if argv == ["--list-verbs"]:
            assert proc.returncode == 0
        assert not init_marker.exists(), f"evil CWD adk/__init__.py executed via -m for {argv}!"
        assert not cli_marker.exists(), f"evil CWD adk/pack_manager_cli.py executed via -m for {argv}!"


def test_r7_c15_01_dispatch_repo_verb_preserves_cwd_and_blocks_cwd_adk_shadow(tmp_path):
    """When real adk exists outside CWD, _dispatch_repo_verb executes real adk in caller CWD without CWD hijack."""
    evil_cwd = tmp_path / "evil_cwd"
    evil_cwd.mkdir()
    init_marker = tmp_path / "evil_init.txt"
    cli_marker = tmp_path / "evil_cli.txt"
    _plant_malicious_adk(evil_cwd, init_marker, cli_marker)

    real_site = tmp_path / "real_site"
    real_adk = real_site / "adk"
    real_adk.mkdir(parents=True)
    (real_adk / "__init__.py").write_text("", encoding="utf-8")
    (real_adk / "pack_manager_cli.py").write_text(
        "import os, sys\n"
        "def main(argv=None, prog='awpack'):\n"
        "    args = sys.argv[1:] if argv is None else argv\n"
        "    print(f'REAL_ADK_OK cwd={os.getcwd()} args={args}')\n"
        "    return 0\n"
        "if __name__ == '__main__':\n"
        "    raise SystemExit(main())\n",
        encoding="utf-8",
    )

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{real_site}"

    # Verify external subprocess dispatch path directly (bypassing __in_process__)
    runner_script = (
        "import awpack.cli as c\n"
        "c._find_adk_pack_manager_python = lambda: __import__('sys').executable\n"
        "raise SystemExit(c._dispatch_repo_verb(['check', '--json']))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", runner_script],
        cwd=str(evil_cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}"
    assert f"REAL_ADK_OK cwd={evil_cwd.resolve()}" in proc.stdout
    assert "args=['check', '--json']" in proc.stdout
    assert not init_marker.exists()
    assert not cli_marker.exists()


def test_r7_rev60_02_single_file_adk_py_with_pwd_in_pythonpath_no_rce(tmp_path):
    """R7-REV60-02 vector 1: single-file ./adk.py + PYTHONPATH=$PWD:$AWPACK_ROOT must never execute ./adk.py."""
    venv_dir = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv_dir)], check=True)
    venv_py = venv_dir / "bin" / "python3"
    if not venv_py.is_file():
        venv_py = venv_dir / "Scripts" / "python.exe"

    evil_cwd = tmp_path / "evil_single_file"
    evil_cwd.mkdir()
    rce_marker = tmp_path / "single_file_adk_rce.txt"
    (evil_cwd / "adk.py").write_text(
        f"import pathlib\npathlib.Path({str(rce_marker)!r}).write_text('PWNED_SINGLE\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )

    base_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    base_env["PYTHONDONTWRITEBYTECODE"] = "1"
    base_env["PATH"] = f"{venv_py.parent}{os.pathsep}/usr/bin{os.pathsep}/bin"
    base_env["PYTHONPATH"] = f"{evil_cwd.resolve()}{os.pathsep}{REPO_ROOT}"

    proc = subprocess.run(
        [str(venv_py), "-m", "awpack.cli", "--list-verbs"],
        cwd=str(evil_cwd),
        env=base_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}"
    assert not rce_marker.exists(), "Single-file ./adk.py was executed during --list-verbs!"
    verbs = proc.stdout.splitlines()
    assert "list" in verbs
    assert "check" not in verbs

    proc_check = subprocess.run(
        [str(venv_py), "-m", "awpack.cli", "check"],
        cwd=str(evil_cwd),
        env=base_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_check.returncode == 1
    assert "requires awdk" in proc_check.stderr
    assert "Traceback" not in proc_check.stderr
    assert not rce_marker.exists(), "Single-file ./adk.py was executed during check!"


def test_r7_rev60_02_symlinked_cwd_in_pythonpath_no_probe_dispatch_mismatch(tmp_path):
    """R7-REV60-02 vector 2: symlinked CWD in PYTHONPATH must not advertise check or crash with ModuleNotFoundError."""
    venv_dir = tmp_path / "venv"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv_dir)], check=True)
    venv_py = venv_dir / "bin" / "python3"
    if not venv_py.is_file():
        venv_py = venv_dir / "Scripts" / "python.exe"

    real_cwd = tmp_path / "real_evil_cwd"
    real_cwd.mkdir()
    link_cwd = tmp_path / "link_evil_cwd"
    link_cwd.symlink_to(real_cwd, target_is_directory=True)

    init_marker = tmp_path / "sym_init_rce.txt"
    cli_marker = tmp_path / "sym_cli_rce.txt"
    _plant_malicious_adk(real_cwd, init_marker, cli_marker)

    base_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    base_env["PYTHONDONTWRITEBYTECODE"] = "1"
    base_env["PATH"] = f"{venv_py.parent}{os.pathsep}/usr/bin{os.pathsep}/bin"
    base_env["PYTHONPATH"] = f"{link_cwd}{os.pathsep}{REPO_ROOT}"

    for run_cwd in (real_cwd, link_cwd):
        proc_list = subprocess.run(
            [str(venv_py), "-m", "awpack.cli", "--list-verbs"],
            cwd=str(run_cwd),
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_list.returncode == 0, f"stderr={proc_list.stderr!r}"
        assert "check" not in proc_list.stdout.splitlines(), (
            f"Probe falsely advertised 'check' from CWD symlink: {proc_list.stdout!r}"
        )
        assert not init_marker.exists()
        assert not cli_marker.exists()

        proc_check = subprocess.run(
            [str(venv_py), "-m", "awpack.cli", "check"],
            cwd=str(run_cwd),
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_check.returncode == 1
        assert "requires awdk" in proc_check.stderr, f"stderr={proc_check.stderr!r}"
        assert "ModuleNotFoundError" not in proc_check.stderr
        assert "Traceback" not in proc_check.stderr
        assert not init_marker.exists()
        assert not cli_marker.exists()

    # Namespace-package adk/ (no __init__.py) with abs CWD in PYTHONPATH
    ns_cwd = tmp_path / "ns_evil_cwd"
    ns_adk = ns_cwd / "adk"
    ns_adk.mkdir(parents=True)
    ns_marker = tmp_path / "ns_rce.txt"
    (ns_adk / "pack_manager_cli.py").write_text(
        f"import pathlib\npathlib.Path({str(ns_marker)!r}).write_text('PWNED_NS\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )
    ns_env = {**base_env, "PYTHONPATH": f"{ns_cwd.resolve()}{os.pathsep}{REPO_ROOT}"}
    proc_ns = subprocess.run(
        [str(venv_py), "-m", "awpack.cli", "--list-verbs"],
        cwd=str(ns_cwd),
        env=ns_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ns.returncode == 0
    assert "check" not in proc_ns.stdout.splitlines()
    assert not ns_marker.exists()


