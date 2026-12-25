"""Unit tests for awpack/packs/aither-brain-mcp."""

from __future__ import annotations

import importlib.util
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_aither_brain_mcp_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_aither_brain_mcp_validates_and_registers_all_4_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR, community=False)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "brain_index_dir",
        "brain_search",
        "brain_status",
        "brain_openaw_sync_plan",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_brain_index_search_excludes_secrets_and_sync_plan(tmp_path):
    tools = _load_tools()
    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "architecture.md").write_text(
        "# Task Engineering\nAgent Harness plus Model solves tasks cleanly.\n",
        encoding="utf-8",
    )
    (docs_dir / ".env").write_text("SECRET_TOKEN=must-never-index\n", encoding="utf-8")
    (docs_dir / "provider_keys.json").write_text('{"openai":"skip"}', encoding="utf-8")
    db = tmp_path / "brain.db"

    idx = tools.brain_index_dir(str(docs_dir), db_path=str(db))
    assert idx["ok"] is True
    assert idx["indexed"] == 1
    assert idx["skipped_secret_files"] == 2
    assert idx["cloud_egress_bytes"] == 0

    hits = tools.brain_search("Harness Model", db_path=str(db))
    assert hits["ok"] is True
    assert hits["count"] == 1
    assert "architecture.md" in hits["hits"][0]["path"]

    secret_hits = tools.brain_search("must-never-index", db_path=str(db))
    assert secret_hits["count"] == 0

    st = tools.brain_status(db_path=str(db))
    assert st["ok"] is True
    assert st["doc_count"] == 1

    plan = tools.brain_openaw_sync_plan("aitherium-sales", str(docs_dir), db_path=str(db))
    assert plan["ok"] is True
    assert plan["requires_explicit_opt_in"] is True
