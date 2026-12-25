"""Unit tests for awpack/packs/mode-engineering-team."""

from __future__ import annotations

import importlib.util
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_mode_engineering_team_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_mode_engineering_team_validates_and_registers_all_3_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "eng_team_status",
        "eng_team_task_plan",
        "eng_team_verify_checklist",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_eng_team_status_plan_and_verify_checklist():
    tools = _load_tools()
    st = tools.eng_team_status()
    assert st["ok"] is True
    assert st["missing_packs"] == []

    plan = tools.eng_team_task_plan(
        "Add BYOK starter preset and verify live",
        preset="byok-starter",
    )
    assert plan["ok"] is True
    assert len(plan["stages"]) == 5
    assert plan["preset"] == "byok-starter"

    chk = tools.eng_team_verify_checklist(
        changed_paths=["awpack/packs/mode-engineering-team/tools.py"],
        require_pq=True,
    )
    assert chk["ok"] is True
    gates = {c["gate"] for c in chk["checks"]}
    assert {"python_quality", "awpack_shelf", "pack_validate", "pytest", "security_seal"}.issubset(
        gates
    )
