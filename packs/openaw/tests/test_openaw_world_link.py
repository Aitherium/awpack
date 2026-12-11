"""openaw pack: group_kind and world_link reach the project create/update request body."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

PACK_DIR = Path(__file__).resolve().parents[1]

LINK = {"workspace_slug": "acme", "town_parcel": "acme:hq", "relay_channel": "#acme"}
OK_200 = {"ok": True, "status": 200, "data": {"ok": True}}
OK_201 = {"ok": True, "status": 201, "data": {"project": {"slug": "acme"}}}


def _load_pack():
    spec = importlib.util.spec_from_file_location("awpack_openaw_wl_test", PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_call(monkeypatch, mod, result: Dict[str, Any]) -> List[Tuple[str, str, Dict[str, Any]]]:
    """Replace the pack's HTTP seam ``_call`` with a recorder that returns ``result``."""
    calls: List[Tuple[str, str, Dict[str, Any]]] = []

    def fake_call(method: str, path: str, **kw: Any) -> Dict[str, Any]:
        calls.append((method, path, kw))
        return dict(result)

    monkeypatch.setattr(mod, "_call", fake_call)
    return calls


def test_update_sends_world_link_exactly(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_200)

    res = mod.openaw_update_project("demo", world_link=dict(LINK), group_kind="team")

    assert res["ok"] is True
    assert len(calls) == 1
    method, path, kw = calls[0]
    assert (method, path) == ("PATCH", "/api/projects/demo")
    assert kw["auth_required"] is True
    assert kw["json"] == {"world_link": LINK, "group_kind": "team"}


def test_update_with_only_world_link_is_a_real_update(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_200)

    res = mod.openaw_update_project("demo", world_link={"workspace_slug": "acme"})

    assert res["ok"] is True
    assert [c[2]["json"] for c in calls] == [{"world_link": {"workspace_slug": "acme"}}]


def test_update_sends_nothing_for_none(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_200)

    mod.openaw_update_project("demo", description="hello", group_kind=None, world_link=None)

    assert [c[2]["json"] for c in calls] == [{"description": "hello"}]

    # Nothing at all to change is still refused before any request is made.
    res = mod.openaw_update_project("demo", group_kind=None, world_link=None)
    assert res["ok"] is False and res["status"] == 400
    assert len(calls) == 1

    # An empty group_kind is "not given", like the other optional strings on create.
    mod.openaw_update_project("demo", description="hello", group_kind="")
    assert calls[-1][2]["json"] == {"description": "hello"}
    res = mod.openaw_update_project("demo", group_kind="")
    assert res["ok"] is False and res["status"] == 400
    assert len(calls) == 2


def test_update_empty_world_link_clears(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_200)

    mod.openaw_update_project("demo", world_link={})

    # The API merges an object into the stored link, so only JSON null removes it.
    body = calls[0][2]["json"]
    assert "world_link" in body and body["world_link"] is None


def test_create_sends_world_link_exactly_in_one_request(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_201)

    res = mod.openaw_create_project("Acme", slug="acme", group_kind="team", world_link=dict(LINK))

    assert res["ok"] is True
    assert [(c[0], c[1]) for c in calls] == [("POST", "/api/projects")]
    body = calls[0][2]["json"]
    assert body["world_link"] == LINK
    assert body["group_kind"] == "team"
    assert body["slug"] == "acme"


def test_create_sends_nothing_for_none(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_201)

    mod.openaw_create_project("Acme", group_kind=None, world_link=None)

    mod.openaw_create_project("Acme", group_kind="", world_link=None)

    assert len(calls) == 2
    for call in calls:
        body = call[2]["json"]
        assert "world_link" not in body
        assert "group_kind" not in body


def test_create_conflict_is_an_error_and_no_patch_follows(monkeypatch):
    mod = _load_pack()
    conflict = {"ok": False, "status": 409, "error": "A project with that slug already exists"}
    calls = _stub_call(monkeypatch, mod, conflict)

    res = mod.openaw_create_project("Acme", slug="acme", world_link=dict(LINK))

    assert res == conflict
    assert [(c[0], c[1]) for c in calls] == [("POST", "/api/projects")]
    assert not any(c[0] == "PATCH" for c in calls)


def test_world_link_unknown_key_is_refused_before_any_request(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_200)

    for res in (
        mod.openaw_update_project("demo", world_link={"workspace": "acme"}),
        mod.openaw_create_project("Acme", world_link={"workspace": "acme"}),
    ):
        assert res["ok"] is False and res["status"] == 400
        assert "world_link has unknown key(s) workspace" in res["error"]
    assert calls == []


def test_world_link_that_is_not_an_object_is_refused_before_any_request(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_200)

    for bad in (["workspace_slug"], 7, "acme", '["workspace_slug"]', '"acme"', "{not json"):
        for res in (
            mod.openaw_update_project("demo", world_link=bad),
            mod.openaw_create_project("Acme", world_link=bad),
        ):
            assert res == {"ok": False, "status": 400, "error": "world_link must be an object"}
    assert calls == []


def test_world_link_as_json_text_is_sent_as_an_object(monkeypatch):
    # A tool schema can advertise world_link as a string; a caller that follows
    # it sends the object as JSON text.
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_200)

    res = mod.openaw_update_project("demo", world_link='{"workspace_slug": "acme"}')
    assert res["ok"] is True
    assert calls[-1][:2] == ("PATCH", "/api/projects/demo")
    assert calls[-1][2]["json"] == {"world_link": {"workspace_slug": "acme"}}

    res = mod.openaw_create_project("Acme", world_link=json.dumps(LINK))
    assert res["ok"] is True
    assert calls[-1][:2] == ("POST", "/api/projects")
    assert calls[-1][2]["json"]["world_link"] == LINK

    # An unknown key inside the text is refused like one inside an object.
    res = mod.openaw_update_project("demo", world_link='{"workspace": "acme"}')
    assert res["ok"] is False and "unknown key(s) workspace" in res["error"]
    assert len(calls) == 2


def test_world_link_empty_or_null_text_is_not_sent(monkeypatch):
    mod = _load_pack()
    calls = _stub_call(monkeypatch, mod, OK_200)

    for blank in ("", "  ", "null"):
        mod.openaw_update_project("demo", description="hello", world_link=blank)
        assert calls[-1][2]["json"] == {"description": "hello"}
        mod.openaw_create_project("Acme", world_link=blank)
        assert "world_link" not in calls[-1][2]["json"]
    assert len(calls) == 6
