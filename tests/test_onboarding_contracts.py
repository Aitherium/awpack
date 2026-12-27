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


def test_show_json_contract_aliases_and_errors(tmp_path: Path) -> None:
    """FINDING-2: awpack show <id|alias> --json emits one valid JSON object for hits, misses, and empty shelves."""
    for query_id in ("opencopilot-dev", "opencopilot.dev", "opencopilot_dev"):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["show", query_id, "--json"], shelf=PACKS_DIR)
        assert rc == 0, f"show {query_id} --json failed: stderr={err.getvalue()!r}"
        payload = json.loads(out.getvalue())
        assert payload["ok"] is True
        assert payload["op"] == "show"
        assert payload["id"] == "opencopilot-dev"
        assert payload["provenance"] == "first-party"
        assert isinstance(payload["manifest"], dict)
        assert payload["manifest"]["id"] == "opencopilot-dev"
        assert "_dir" not in payload["manifest"]
        assert payload["detail"] == "shown opencopilot-dev"

    # Nonexistent pack -> rc=1 and valid JSON on stdout
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(["show", "nonexistent", "--json"], shelf=PACKS_DIR)
    assert rc == 1
    payload = json.loads(out.getvalue())
    assert payload["ok"] is False
    assert payload["op"] == "show"
    assert payload["id"] == "nonexistent"
    assert "not found" in payload["detail"]

    # Empty shelf -> rc=2 and valid JSON on stdout
    empty_shelf = tmp_path / "empty"
    empty_shelf.mkdir()
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(["show", "opencopilot-dev", "--json"], shelf=empty_shelf)
    assert rc == 2
    payload = json.loads(out.getvalue())
    assert payload["ok"] is False
    assert payload["op"] == "show"
    assert "no packs on the shelf" in payload["detail"]


def test_every_pack_advertising_adk_pack_build_validates_and_builds(tmp_path: Path) -> None:
    """FINDING-1: Every pack advertising `adk pack build` validates with zero PKA errors and builds a .tar.gz."""
    import tarfile

    known_tiers = {"community", "free", "builder", "professional", "enterprise"}
    valid_kinds = {"toolpack", "tools", "skillpack", "agent", "ui", "app", "bundle"}

    advertising: list[Path] = []
    for pack_dir in sorted(PACKS_DIR.iterdir()):
        if not pack_dir.is_dir():
            continue
        pack_yaml = (pack_dir / "pack.yaml").read_text(encoding="utf-8") if (pack_dir / "pack.yaml").is_file() else ""
        readme = (pack_dir / "README.md").read_text(encoding="utf-8") if (pack_dir / "README.md").is_file() else ""
        if "adk pack build" in pack_yaml or "adk pack build" in readme:
            advertising.append(pack_dir)

    assert len(advertising) >= 25, f"Expected >=25 packs advertising adk pack build, found {len(advertising)}"

    # Static v2 manifest sanity (always runs even without awdk installed)
    for pack_dir in advertising:
        data = yaml.safe_load((pack_dir / "pack.yaml").read_text(encoding="utf-8"))
        assert data.get("schema") == "aither.pack/v2", f"{pack_dir.name}: missing schema: aither.pack/v2"
        assert str(data.get("kind") or "").lower() in valid_kinds, f"{pack_dir.name}: invalid kind"
        assert str(data.get("name") or "").strip(), f"{pack_dir.name}: missing name"
        assert str(data.get("description") or "").strip(), f"{pack_dir.name}: missing description"
        assert str(data.get("tier") or "free").lower() in known_tiers, f"{pack_dir.name}: invalid tier"

    # Reserved-namespace first-party packs must use awpack install, not community adk pack build
    for reserved_id in ("aither-brain-mcp", "aither-mail-calendar"):
        text = (PACKS_DIR / reserved_id / "pack.yaml").read_text(encoding="utf-8")
        assert "adk pack build" not in text, f"{reserved_id} must not advertise adk pack build (PKA003)"
        assert f"awpack install {reserved_id}" in text

    # Full end-to-end validation + build through real adk.pack_author when awdk is importable
    try:
        from adk import pack_author
    except ImportError:
        return

    for pack_dir in advertising:
        rep = pack_author.validate(pack_dir, community=True)
        assert rep.ok, f"{pack_dir.name} failed adk.pack_author.validate: {[str(f) for f in rep.findings]}"
        out_dir = tmp_path / pack_dir.name
        built = pack_author.build(pack_dir, out_dir)
        assert built.tarball.is_file(), f"{pack_dir.name} did not produce tarball"
        assert tarfile.is_tarfile(built.tarball), f"{pack_dir.name} produced invalid tarball"

    for reserved_id in ("aither-brain-mcp", "aither-mail-calendar"):
        rep = pack_author.validate(PACKS_DIR / reserved_id, community=False)
        assert rep.ok, f"{reserved_id} failed first-party validate: {[str(f) for f in rep.findings]}"


def test_fusion_coding_autoscale_and_subworld_pass_json_body() -> None:
    """Polish: fusion_coding_autoscale(set) and fusion_coding_subworld pass json_body= matching _request_json."""
    import asyncio
    import importlib.util
    import inspect
    from unittest import mock

    tools_path = PACKS_DIR / "fusion-coding" / "tools.py"
    spec = importlib.util.spec_from_file_location("test_fusion_coding_tools", tools_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    sig = inspect.signature(mod._request_json)
    assert "json_body" in sig.parameters
    assert "body" not in sig.parameters

    calls: list[dict] = []

    async def strict_fake_request_json(*args, **kwargs):
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
        calls.append(dict(bound.arguments))
        return {"applied": True}

    with mock.patch.object(mod, "_request_json", side_effect=strict_fake_request_json):
        res1 = json.loads(asyncio.run(mod.fusion_coding_autoscale(action="set", mode="burst")))
        res2 = json.loads(
            asyncio.run(mod.fusion_coding_subworld("tnt_1", "ws_1", "owner@example.test", preset="sovereign"))
        )

    assert res1["ok"] is True and res1["applied"] is True
    assert res2["ok"] is True and res2["applied"] is True
    assert calls[0]["json_body"]["mode"] == "burst"
    assert calls[1]["json_body"]["owner_email"] == "owner@example.test"


def test_constellation_widgets_reference_awcopilot_not_aitherconnect() -> None:
    """Polish: Ecosystem constellation widgets reference canonical awcopilot instead of AitherConnect."""
    for rel in ("aither-constellation.js", "docs/aither-constellation.js"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert 'id: "awcopilot"' in text
        assert "AitherConnect" not in text

