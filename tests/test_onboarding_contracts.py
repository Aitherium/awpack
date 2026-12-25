"""Onboarding, alias, license, and catalog contract tests for Aitherium/awpack (AWPACK-03..08)."""

from __future__ import annotations

import contextlib
import io
import json
import re
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKS_DIR = REPO_ROOT / "packs"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from awpack import cli  # noqa: E402


def test_opencopilot_dev_alias_resolves_across_show_install_verify_and_remove(tmp_path: Path) -> None:
    """AWPACK-04: opencopilot.dev & opencopilot_dev aliases resolve cleanly to canonical opencopilot-dev."""
    shelf = tmp_path / "shelf"
    pack_dir = shelf / "opencopilot-dev"
    pack_dir.mkdir(parents=True)
    (pack_dir / "pack.yaml").write_text(
        "id: opencopilot-dev\nversion: 0.1.0\nsummary: test opencopilot\nstatus: preview\n"
        "install: echo ok\nneeds: []\n",
        encoding="utf-8",
    )
    dest = tmp_path / "agents"

    # show alias
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["show", "opencopilot.dev"], shelf=shelf)
    assert rc == 0
    assert "Pack: opencopilot-dev" in out.getvalue()

    # install via dot alias installs to canonical <dest>/opencopilot-dev
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["install", "opencopilot.dev", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 0
    payload = json.loads(out.getvalue())
    assert payload["ok"] is True
    assert payload["id"] == "opencopilot-dev"
    assert (dest / "opencopilot-dev" / "pack.yaml").is_file()
    assert not (dest / "opencopilot.dev").exists()

    # verify via alias
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["verify", "opencopilot.dev", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 0
    assert json.loads(out.getvalue())["id"] == "opencopilot-dev"

    # remove via alias
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["remove", "opencopilot.dev", "--dest", str(dest), "--json"], shelf=shelf)
    assert rc == 0
    assert not (dest / "opencopilot-dev").exists()


def test_no_broken_pip_install_awpack_or_dir_pack_install_or_private_monorepo_refs() -> None:
    """AWPACK-03: Zero bare `pip install awpack`, zero `adk pack install ./awpack/packs/`, zero `AitherOS/packages/`."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert not re.search(r"^\s*pip install awpack\s*$", readme, re.MULTILINE)
    assert 'pip install "git+https://github.com/Aitherium/awpack.git"' in readme
    assert "adk pack install ./awpack/packs/" not in readme
    assert "Aitherium/AitherConnect" not in readme

    for p in sorted(PACKS_DIR.iterdir()):
        if not p.is_dir():
            continue
        for fname in ("pack.yaml", "README.md"):
            fpath = p / fname
            if fpath.is_file():
                text = fpath.read_text(encoding="utf-8")
                assert "adk pack install ./awpack/packs/" not in text, f"Broken dir install in {fpath}"
                assert "AitherOS/packages/" not in text, f"Private monorepo path in {fpath}"


def test_awconnect_and_opencopilot_dev_license_and_metadata_honesty() -> None:
    """AWPACK-04 & AWPACK-05: Accurate MITNC-1.0 licenses, v5.2.2 awcopilot dist/, 40-pack README."""
    awconnect_yaml = yaml.safe_load((PACKS_DIR / "awconnect" / "pack.yaml").read_text(encoding="utf-8"))
    assert awconnect_yaml["licence"] == "LicenseRef-MITNC-1.0"
    assert "dist/" in awconnect_yaml["install"]
    assert "5.2.2" in (PACKS_DIR / "awconnect" / "pack.yaml").read_text(encoding="utf-8")
    assert "detail/awcopilot/peeojgjhjficedkncdejbfnacooodbak" in awconnect_yaml["install"]

    awconnect_readme = (PACKS_DIR / "awconnect" / "README.md").read_text(encoding="utf-8")
    assert "LicenseRef-MITNC-1.0" in awconnect_readme
    assert "5.2.2" in awconnect_readme
    assert "dist/" in awconnect_readme
    assert "hlmfknhcfhjjngckfpacgleffckpmphe" in awconnect_readme
    assert "com.aitherium.awconnect" in awconnect_readme

    ocp_yaml = yaml.safe_load((PACKS_DIR / "opencopilot-dev" / "pack.yaml").read_text(encoding="utf-8"))
    assert ocp_yaml["licence"] == "LicenseRef-MITNC-1.0"
    assert "pip install awdk openaw-copilot" in ocp_yaml["install"]
    assert "aither-adk" not in ocp_yaml["install"]

    root_readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "13 packs currently ship" not in root_readme
    assert "40 packs currently ship" in root_readme
    assert "| `awconnect` | preview | LicenseRef-MITNC-1.0 |" in root_readme


def test_every_pack_directory_ships_readme_md() -> None:
    """AWPACK-08: Every pack under packs/ satisfies the minimum contract (pack.yaml + README.md)."""
    missing = [
        d.name for d in sorted(PACKS_DIR.iterdir()) if d.is_dir() and not (d / "README.md").is_file()
    ]
    assert missing == [], f"Packs missing README.md: {missing}"
