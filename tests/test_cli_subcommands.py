"""Tests for awpack CLI flags, subcommands, JSON output, and error paths."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import awpack  # noqa: E402
from awpack import cli  # noqa: E402


def _make_shelf(
    tmp_path: Path,
    *,
    provenance: str | None = "first-party",
    packs: dict[str, str] | None = None,
) -> Path:
    shelf = tmp_path / "shelf"
    shelf.mkdir(parents=True, exist_ok=True)
    if provenance is not None:
        (shelf / "shelf.yaml").write_text(f"provenance: {provenance}\n", encoding="utf-8")
    if packs is None:
        packs = {
            "alpha": (
                "id: alpha\n"
                "version: 1.2.3\n"
                "summary: Alpha helper pack\n"
                "status: published\n"
                "tools: [alpha_run]\n"
                "install: echo alpha\n"
                "needs: []\n"
            ),
            "beta": (
                "id: beta\n"
                "version: 0.4.0\n"
                "summary: Beta dependent pack\n"
                "status: preview\n"
                "tools: [beta_exec]\n"
                "install: echo beta\n"
                "needs: [alpha]\n"
            ),
        }
    for pid, content in packs.items():
        d = shelf / pid
        d.mkdir(parents=True, exist_ok=True)
        (d / "pack.yaml").write_text(content, encoding="utf-8")
        (d / "README.md").write_text(f"# {pid}\n", encoding="utf-8")
    return shelf


def _run_cli(argv: list[str], shelf: Path | None = None) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv, shelf=shelf)
    return rc, out.getvalue(), err.getvalue()


def test_version_flag_and_short_flag():
    for flag in ("--version", "-V"):
        rc, out, err = _run_cli([flag])
        assert rc == 0
        assert err == ""
        assert out.strip() == f"awpack {awpack.__version__}"


def test_version_flag_subprocess():
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    proc = subprocess.run(
        [sys.executable, "-m", "awpack.cli", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"awpack {awpack.__version__}"


def test_self_test_and_list_verbs():
    rc, out, _ = _run_cli(["--list-verbs"])
    assert rc == 0
    verbs = out.strip().splitlines()
    assert verbs == list(cli.VERBS)

    rc_st, out_st, _ = _run_cli(["--self-test"])
    assert rc_st == 0
    assert "self-test:" in out_st


def test_usage_and_argument_errors(tmp_path):
    shelf = _make_shelf(tmp_path)

    # No args
    rc, _, err = _run_cli([], shelf=shelf)
    assert rc == 1 and "usage:" in err

    # Unknown command
    rc, _, err = _run_cli(["bogus-cmd"], shelf=shelf)
    assert rc == 1 and "unknown command" in err

    # Missing pack id for subcommands requiring one
    for sub in ("show", "install", "verify", "remove"):
        rc, _, err = _run_cli([sub], shelf=shelf)
        assert rc == 1 and f"usage: awpack {sub}" in err

    # Missing collection for apply
    rc, _, err = _run_cli(["apply"], shelf=shelf)
    assert rc == 1 and "usage: awpack apply" in err

    # Flags missing values
    for flag in ("--dest", "--ref"):
        rc, _, err = _run_cli(["install", "alpha", flag], shelf=shelf)
        assert rc == 1 and f"{flag} needs a value" in err


def test_list_and_show_text_and_json(tmp_path):
    shelf = _make_shelf(tmp_path)

    rc, out, _ = _run_cli(["list"], shelf=shelf)
    assert rc == 0
    assert "first-party" in out
    assert "alpha" in out and "beta" in out

    rc, out, _ = _run_cli(["list", "--json"], shelf=shelf)
    assert rc == 0
    obj = json.loads(out)
    assert obj["ok"] is True
    assert obj["op"] == "list"
    assert obj["provenance"] == "first-party"
    assert [p["id"] for p in obj["packs"]] == ["alpha", "beta"]

    rc, out, _ = _run_cli(["show", "alpha"], shelf=shelf)
    assert rc == 0
    assert "Pack: alpha" in out and "[first-party]" in out
    assert "version: 1.2.3" in out

    rc, _, err = _run_cli(["show", "nonexistent"], shelf=shelf)
    assert rc == 1 and "pack not found" in err


def test_empty_and_malformed_shelves_exit_2(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()

    rc, out, _ = _run_cli(["list", "--json"], shelf=empty)
    assert rc == 2 and json.loads(out)["ok"] is False

    rc, _, err = _run_cli(["show", "alpha"], shelf=empty)
    assert rc == 2 and "no packs on the shelf" in err

    bad_prov = tmp_path / "bad_prov"
    bad_prov.mkdir()
    (bad_prov / "shelf.yaml").write_text("provenance: unknown-origin\n", encoding="utf-8")
    rc, out, _ = _run_cli(["list", "--json"], shelf=bad_prov)
    assert rc == 2
    obj = json.loads(out)
    assert obj["ok"] is False and "provenance" in obj["detail"]


def test_install_verify_replace_remove_lifecycle(tmp_path, monkeypatch):
    shelf = _make_shelf(tmp_path)
    dest = tmp_path / "agents"
    env_dest = tmp_path / "env_agents"
    monkeypatch.setenv("AWPACK_INSTALL_DIR", str(env_dest))

    # Install using AWPACK_INSTALL_DIR when --dest omitted
    rc, out, _ = _run_cli(["install", "alpha", "--json"], shelf=shelf)
    assert rc == 0
    obj = json.loads(out)
    assert obj["ok"] is True and obj["dest"] == str(env_dest / "alpha")
    assert obj["next"] == "echo alpha"

    # --dest=... syntax overrides AWPACK_INSTALL_DIR and --ref=... is accepted
    rc, out, _ = _run_cli(
        ["install", "beta", f"--dest={dest}", "--ref=deadbeef", "--json"],
        shelf=shelf,
    )
    assert rc == 0
    obj = json.loads(out)
    assert obj["ok"] is True and obj["dest"] == str(dest / "beta")

    # Re-install without --replace refuses
    rc, out, _ = _run_cli(["install", "beta", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 1 and "already installed" in json.loads(out)["detail"]

    # Verify passes
    rc, out, _ = _run_cli(["verify", "beta", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 0 and json.loads(out)["ok"] is True

    # --replace swaps cleanly and removes stale files
    stale = dest / "beta" / "stale.tmp"
    stale.write_text("stale", encoding="utf-8")
    rc, out, _ = _run_cli(
        ["install", "beta", "--dest", str(dest), "--replace", "--json"],
        shelf=shelf,
    )
    assert rc == 0 and json.loads(out)["ok"] is True
    assert not stale.exists()

    # Remove succeeds, then verify & second remove refuse
    rc, out, _ = _run_cli(["remove", "beta", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 0 and json.loads(out)["ok"] is True
    assert not (dest / "beta").exists()

    rc, out, _ = _run_cli(["verify", "beta", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 1 and "not installed" in json.loads(out)["detail"]

    rc, out, _ = _run_cli(["remove", "beta", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 1 and "not installed" in json.loads(out)["detail"]


def test_community_provenance_gate(tmp_path):
    shelf = _make_shelf(tmp_path, provenance="community")
    dest = tmp_path / "agents"

    rc, out, _ = _run_cli(["list", "--json"], shelf=shelf)
    assert rc == 0 and json.loads(out)["provenance"] == "community"

    rc, out, _ = _run_cli(["install", "alpha", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 1 and "COMMUNITY" in json.loads(out)["detail"]
    assert not (dest / "alpha").exists()

    rc, out, _ = _run_cli(
        ["install", "alpha", "--dest", str(dest), "--allow-community", "--json"],
        shelf=shelf,
    )
    assert rc == 0 and json.loads(out)["ok"] is True
    assert (dest / "alpha" / "pack.yaml").is_file()


def test_remove_refuses_path_traversal_and_non_pack_dirs(tmp_path):
    shelf = _make_shelf(tmp_path)
    dest = tmp_path / "agents"
    dest.mkdir()

    for bad_id in ("../escape", "a/b", "a\\b", ".", ".."):
        rc, out, _ = _run_cli(["remove", bad_id, "--dest", str(dest), "--json"], shelf=shelf)
        assert rc == 1 and "invalid pack id" in json.loads(out)["detail"]

    # Directory without pack.yaml
    unrelated = dest / "unrelated"
    unrelated.mkdir()
    (unrelated / "data.txt").write_text("important", encoding="utf-8")
    rc, out, _ = _run_cli(["remove", "unrelated", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 1 and (unrelated / "data.txt").is_file()

    # Directory whose pack.yaml declares a different id
    mismatch = dest / "alpha"
    mismatch.mkdir()
    (mismatch / "pack.yaml").write_text("id: someone_else\n", encoding="utf-8")
    rc, out, _ = _run_cli(["remove", "alpha", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 1 and "declares id" in json.loads(out)["detail"]
    assert (mismatch / "pack.yaml").is_file()
