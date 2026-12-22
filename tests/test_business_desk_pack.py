"""Validation, load-test, and functional tests for `awpack/packs/business-desk`."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PACK_DIR = REPO_ROOT / "awpack" / "packs" / "business-desk"


def _load_pack_module():
    spec = importlib.util.spec_from_file_location(
        "awpack_business_desk_test", PACK_DIR / "__init__.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_pack_author_validate_and_dev_load():
    from adk import pack_author

    val = pack_author.validate(PACK_DIR)
    assert val.ok, f"pack_author.validate failed: {val}"

    loaded = pack_author.dev_load(PACK_DIR)
    assert loaded.ok, f"pack_author.dev_load failed: {loaded}"
    assert len(getattr(loaded, "tools", ())) >= 0


def test_business_desk_pack_tools_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AITHER_HOME", str(tmp_path))
    mod = _load_pack_module()

    cfg = mod.business_desk_configure(
        business_name="Summit Electric",
        privacy_mode="sovereign",
        hosting_platform="desktop_self_hosted",
        team_seats=6,
    )
    assert cfg["ok"] is True
    assert cfg["config"]["workspace_slug"] == "summit-electric"
    assert cfg["cloud_egress_bytes"] == 0

    model = mod.business_desk_select_model(ram_gb=32, vram_gb=12, gpu_name="RTX 5070")
    assert model["model"]["id"] == "aithercore-14b-spine-v2.1"

    twin = mod.business_desk_plan_twin(platform_id="office_box_awnix")
    assert twin["platform"]["id"] == "office_box_awnix"
    assert "aither-aitherone.container" in twin["provisioning"]["services"]

    ws = mod.business_desk_workspaces()
    assert (
        ws["openaw_org"]["aitherone_workspace"]
        == "https://www.openaw.org/one?project=summit-electric"
    )

    md_file = tmp_path / "CLAUDE.md"
    md_file.write_text("# Summit Electric SOP\nSend quotes within 2 hours.\n", encoding="utf-8")
    mig = mod.business_desk_migrate_claude(claude_md=str(md_file))
    assert mig["ok"] is True
    assert mig["instructions_imported"] == 1
    assert mig["cloud_egress_bytes"] == 0

    class _FakeRegistry:
        def __init__(self):
            self.items = []

        def register(self, fn, *, name, description, action_class):
            self.items.append((name, action_class, bool(description)))

    reg = _FakeRegistry()
    assert mod.register(reg) == 6
    assert len(reg.items) == 6
