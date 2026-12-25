"""Unit tests for the home-ops ambient OS, Home Assistant, media & life memory pack."""

from __future__ import annotations

import importlib.util
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("home_ops_tools", PACK_DIR / "tools.py")
assert SPEC is not None and SPEC.loader is not None
tools = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tools)


def test_widget_lifecycle_add_list_remove_undo(tmp_path: Path) -> None:
    wf = str(tmp_path / "widgets.json")
    r1 = tools.widget_add(
        widget_id="solar-watts",
        kind="home_assistant",
        label="Solar",
        icon="☀",
        source={"entity_id": "sensor.house_power_w", "unit": "W"},
        rules=[{"lt": 0, "tone": "green"}, {"gte": 0, "tone": "red"}],
        widgets_file=wf,
    )
    assert r1["ok"] is True
    assert r1["total_widgets"] == 1

    listed = tools.widget_list(widgets_file=wf)
    assert len(listed["widgets"]) == 1

    rm = tools.widget_remove("solar-watts", widgets_file=wf)
    assert rm["ok"] is True
    assert rm["remaining"] == 0

    undone = tools.widget_undo(widgets_file=wf)
    assert undone["ok"] is True
    assert undone["total_widgets"] == 1


def test_ha_trigger_gates_locks_behind_decision_card() -> None:
    blocked = tools.ha_trigger_action("lock", "unlock", "lock.front_door")
    assert blocked["ok"] is False
    assert blocked["status"] == "decision_card_required"


def test_media_organize_detects_missing_subtitles_and_naming(tmp_path: Path) -> None:
    (tmp_path / "Andor.S01E01.mkv").write_bytes(b"video")
    (tmp_path / "Dune.mkv").write_bytes(b"video")
    (tmp_path / "Dune.en.srt").write_text("1\n00:00:01,000 --> 00:00:02,000\nHi\n")

    res = tools.media_organize_library(str(tmp_path), apply_changes=False)
    assert res["ok"] is True
    assert res["videos_scanned"] == 2
    assert res["missing_subtitles_count"] == 1
    assert "Andor.S01E01.mkv" in res["missing_subtitles"]
    assert res["dry_run"] is True
    assert any(s["to"] == "Andor S01E01.mkv" for s in res["naming_suggestions"])


def test_life_memory_and_taste_grounded_media_recommend(tmp_path: Path) -> None:
    pf = str(tmp_path / "life_profile.json")
    tools.life_remember_preference(
        "media", "liked_genres", ["sci-fi", "cyberpunk"], profile_file=pf
    )
    tools.life_remember_preference("media", "disliked_genres", ["romcom"], profile_file=pf)
    tools.life_remember_preference(
        "media", "watched_titles", ["Blade Runner 2049"], profile_file=pf
    )

    recs = tools.media_recommend(
        candidates=[
            {"title": "Blade Runner 2049", "genres": ["sci-fi", "cyberpunk"], "rating": 9.0},
            {"title": "Love Actually", "genres": ["romcom"], "rating": 8.0},
            {"title": "Pantheon", "genres": ["sci-fi", "cyberpunk"], "rating": 8.5},
        ],
        profile_file=pf,
    )
    assert recs["ok"] is True
    titles = [r["title"] for r in recs["recommendations"]]
    assert "Blade Runner 2049" not in titles
    assert titles[0] == "Pantheon"
