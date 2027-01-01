"""Offline unit tests for the bead-space ToolPack (manifests, shelf, and all 5 tools)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

PACK_DIR = Path(__file__).resolve().parents[1]
PACKS_DIR = PACK_DIR.parent
AWPACK_ROOT = PACKS_DIR.parent

EXPECTED_TOOLS = ("bead_graph", "bead_list", "bead_add", "bead_update", "bead_link")


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeResponse:
    def __init__(self, status_code: int, body: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._body = body
        self.text = text

    def json(self) -> Any:
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class _FakeClient:
    def __init__(self, handler) -> None:
        self._handler = handler

    def __enter__(self) -> "_FakeClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json: Optional[Dict[str, Any]] = None,
    ) -> _FakeResponse:
        return self._handler(method, url, headers or {}, params, json)


def test_manifests_and_shelf_register_bead_space_cleanly():
    pack_doc = yaml.safe_load((PACK_DIR / "pack.yaml").read_text(encoding="utf-8"))
    tp_doc = yaml.safe_load((PACK_DIR / ".toolpack.yaml").read_text(encoding="utf-8"))

    assert pack_doc["schema"] == "aither.pack/v2"
    assert pack_doc["kind"] == "toolpack"
    assert pack_doc["id"] == "bead-space"
    assert pack_doc["tier"] == "free"
    assert tuple(pack_doc["tools"]) == EXPECTED_TOOLS

    assert tp_doc["id"] == "bead-space"
    assert tp_doc["version"] == pack_doc["version"]
    assert tp_doc["tier"] == "free"
    assert tp_doc["mcp_tools"] == ["bead_*"]

    if str(AWPACK_ROOT) not in sys.path:
        sys.path.insert(0, str(AWPACK_ROOT))
    from awpack.cli import PackRegistry

    shelf_doc = yaml.safe_load((PACKS_DIR / "shelf.yaml").read_text(encoding="utf-8"))
    assert shelf_doc["provenance"] == "first-party"
    listed = [
        pid
        for key, vals in shelf_doc.items()
        if key != "provenance" and isinstance(vals, list)
        for pid in vals
    ]
    assert "bead-space" in listed

    reg = PackRegistry(PACKS_DIR)
    reg.discover()
    assert not reg.errors, reg.errors
    manifest = reg.get("bead-space")
    assert manifest is not None and manifest["id"] == "bead-space"
    assert tuple(manifest["tools"]) == EXPECTED_TOOLS


def test_register_exposes_all_five_tools_with_read_write_classes():
    mod = _load("bead_space_init_test")
    seen: Dict[str, str] = {}

    class _Reg:
        def register(self, fn, *, name, description, action_class):
            assert callable(fn)
            assert description
            seen[name] = action_class

    count = mod.register(_Reg())
    assert count == 5
    assert tuple(seen.keys()) == EXPECTED_TOOLS
    assert seen["bead_graph"] == "read"
    assert seen["bead_list"] == "read"
    assert seen["bead_add"] == "write"
    assert seen["bead_update"] == "write"
    assert seen["bead_link"] == "write"


def test_bead_graph_public_operator_and_surface_metadata(monkeypatch):
    mod = _load("bead_space_graph_test")
    monkeypatch.setenv("AITHER_BEADSPACE_URL", "https://api.example.test/")
    monkeypatch.setenv("AITHER_BEADSPACE_WEB_URL", "https://app.example.test/?app=bead-space")

    calls: List[Dict[str, Any]] = []

    def _handler(method, url, headers, params, payload):
        calls.append(
            {"method": method, "url": url, "headers": headers, "params": params, "json": payload}
        )
        body = {"nodes": [{"id": "b1"}], "links": [], "meta": {"total_beads": 1}}
        return _FakeResponse(200, body)

    monkeypatch.setattr(mod, "_client_factory", lambda: _FakeClient(_handler))
    monkeypatch.setattr(mod, "_bearer", lambda: "")

    pub = mod.bead_graph(max_nodes=999)
    assert pub["ok"] is True
    assert pub["status"] == 200
    assert pub["data"]["meta"]["total_beads"] == 1
    assert pub["mobile_deep_link"] == "aither://beadspace"
    assert pub["desktop_extension"] == "bead-space"
    assert pub["beadspace_url"] == "https://api.example.test"
    assert pub["web_url"] == "https://app.example.test/?app=bead-space"
    assert calls[0]["url"] == "https://api.example.test/api/beadspace/graph"
    assert calls[0]["params"] == {"view": "public", "max_nodes": 400}

    scoped = mod.bead_graph(agent="Lyra", view="public", max_nodes=10)
    assert scoped["ok"] is True
    assert scoped["mobile_deep_link"] == "aither://beadspace?agent=lyra"
    assert scoped["web_url"] == "https://app.example.test/?app=bead-space&agent=lyra"
    assert calls[1]["params"]["agent"] == "lyra"

    op_unauth = mod.bead_graph(view="operator")
    assert op_unauth["ok"] is False and op_unauth["status"] == 401
    assert op_unauth["mobile_deep_link"] == "aither://beadspace"


def test_bead_crud_links_auth_and_error_handling(monkeypatch):
    mod = _load("bead_space_crud_test")
    monkeypatch.delenv("AITHER_BEADSPACE_URL", raising=False)
    monkeypatch.delenv("AITHER_BEADSPACE_WEB_URL", raising=False)
    monkeypatch.setattr(mod, "_bearer", lambda: "test-jwt-placeholder")

    calls: List[Dict[str, Any]] = []

    def _handler(method, url, headers, params, payload):
        calls.append({"method": method, "url": url, "headers": headers, "json": payload})
        if method == "PATCH" and "forbidden" in url:
            return _FakeResponse(403, {"detail": "cannot edit another agent's bead"})
        return _FakeResponse(200, {"ok": True, "echo": payload})

    monkeypatch.setattr(mod, "_client_factory", lambda: _FakeClient(_handler))

    listed = mod.bead_list()
    assert listed["ok"] is True and listed["mobile_deep_link"] == "aither://beadspace"
    assert calls[-1]["headers"]["Authorization"] == "Bearer test-jwt-placeholder"

    added = mod.bead_add(
        "Ship BeadSpace parity", status="in_progress", visibility="public", parent_id="p-1"
    )
    assert added["ok"] is True
    assert calls[-1]["json"] == {
        "title": "Ship BeadSpace parity",
        "status": "in_progress",
        "visibility": "public",
        "parent_id": "p-1",
    }

    bad_add = mod.bead_add("   ")
    assert bad_add["ok"] is False and bad_add["status"] == 422

    updated = mod.bead_update("bead/123", status="done")
    assert updated["ok"] is True
    assert calls[-1]["url"].endswith("/api/beadspace/beads/bead%2F123")
    assert calls[-1]["json"] == {"status": "done"}

    empty_upd = mod.bead_update("bead-1")
    assert empty_upd["ok"] is False and empty_upd["status"] == 422

    refused = mod.bead_update("forbidden-bead", title="hijack")
    assert refused["ok"] is False and refused["status"] == 403
    assert "another agent" in refused["error"]

    linked = mod.bead_link("b-1", "b-2", kind="blocks")
    assert linked["ok"] is True
    assert calls[-1]["json"] == {"source": "b-1", "target": "b-2", "kind": "blocks"}

    bad_link = mod.bead_link("b-1", "", kind="related")
    assert bad_link["ok"] is False and bad_link["status"] == 422

    def _offline_factory():
        raise ConnectionError("network unreachable")

    monkeypatch.setattr(mod, "_client_factory", _offline_factory)
    down = mod.bead_graph()
    assert down["ok"] is False and down["status"] == 0
    assert "ConnectionError" in down["error"]
    assert down["mobile_deep_link"] == "aither://beadspace"
