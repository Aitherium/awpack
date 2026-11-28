"""Unit tests for the openaw awpack tool pack."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, Dict, List, Tuple


PACK_DIR = Path(__file__).resolve().parents[1]


def _load_pack():
    spec = importlib.util.spec_from_file_location("awpack_openaw_test", PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeResponse:
    def __init__(self, status_code: int, body: Any):
        self.status_code = status_code
        self._body = body
        self.text = str(body)

    def json(self):
        return self._body


class _FakeClient:
    def __init__(self, calls: List[Tuple[str, str, Dict[str, Any]]], handler):
        self.calls = calls
        self.handler = handler

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def request(self, method: str, url: str, **kw):
        self.calls.append((method, url, kw))
        return self.handler(method, url, kw)


def test_register_registers_all_13_tools():
    mod = _load_pack()
    seen: Dict[str, str] = {}

    class _Reg:
        def register(self, fn, *, name, description, action_class):
            assert callable(fn)
            assert description
            seen[name] = action_class

    count = mod.register(_Reg())
    assert count == len(mod.TOOLS)
    assert count >= 13
    assert set(seen.keys()) == {fn.__name__ for fn in mod.TOOLS}
    assert seen["openaw_projects"] == "read"
    assert seen["openaw_create_project"] == "write"


def test_missing_token_returns_actionable_401(monkeypatch):
    mod = _load_pack()
    monkeypatch.delenv("OPENAW_PAT", raising=False)
    monkeypatch.delenv("OPENAW_PAT_FILE", raising=False)
    monkeypatch.setattr(mod, "_read_token_file", lambda _p: "")
    # Ensure local keyring doesn't interfere with missing-token test
    monkeypatch.setitem(__import__("sys").modules, "adk.builtin_tools", type("M", (), {"secret_get": staticmethod(lambda _k: '{"error": "not found"}')})())
    # ensure AuthStore fallback doesn't leak a real profile into missing-token test
    monkeypatch.setitem(
        __import__("sys").modules,
        "adk.auth",
        type("M", (), {"AuthStore": type("S", (), {"get_active_profile": lambda self: None})})(),
    )
    res = mod.openaw_create_project("Test Private Lab")
    assert res["ok"] is False
    assert res["status"] == 401
    assert "adk login" in res["error"]
    assert "--from-file" in res["error"]


def test_token_falls_back_to_adk_device_flow_login(monkeypatch):
    mod = _load_pack()
    monkeypatch.delenv("OPENAW_PAT", raising=False)
    monkeypatch.delenv("OPENAW_PAT_FILE", raising=False)
    monkeypatch.setattr(mod, "_read_token_file", lambda _p: "")
    monkeypatch.setitem(
        __import__("sys").modules,
        "adk.builtin_tools",
        type("M", (), {"secret_get": staticmethod(lambda _k: '{"error": "not found"}')})(),
    )

    # Local-only profile must NOT be sent to production openaw.org
    monkeypatch.setitem(
        __import__("sys").modules,
        "adk.auth",
        type(
            "M",
            (),
            {
                "AuthStore": type(
                    "S",
                    (),
                    {"get_active_profile": lambda self: {"endpoint": "local", "access_token": "local-dummy"}},
                )
            },
        )(),
    )
    assert mod._token() == ""

    # Cloud AitherIdentity device-flow profile IS used automatically
    monkeypatch.setitem(
        __import__("sys").modules,
        "adk.auth",
        type(
            "M",
            (),
            {
                "AuthStore": type(
                    "S",
                    (),
                    {
                        "get_active_profile": lambda self: {
                            "endpoint": "https://idp.aitherium.com/identity",
                            "access_token": "eyJhbGciOiJSUzI1NiJ9.device-flow-jwt.sig",
                        }
                    },
                )
            },
        )(),
    )
    assert mod._token() == "eyJhbGciOiJSUzI1NiJ9.device-flow-jwt.sig"


def test_token_resolves_from_downloaded_file_formats(monkeypatch, tmp_path):
    mod = _load_pack()
    monkeypatch.delenv("OPENAW_PAT", raising=False)

    # Raw text file via OPENAW_PAT_FILE
    raw_f = tmp_path / "openaw.txt"
    raw_f.write_text("oaw_pat_raw_123\n", encoding="utf-8")
    monkeypatch.setenv("OPENAW_PAT_FILE", str(raw_f))
    assert mod._token() == "oaw_pat_raw_123"

    # .env file via OPENAW_PAT_FILE
    env_f = tmp_path / "openaw.env"
    env_f.write_text("# downloaded\nexport OPENAW_PAT='oaw_pat_env_456'\n", encoding="utf-8")
    monkeypatch.setenv("OPENAW_PAT_FILE", str(env_f))
    assert mod._token() == "oaw_pat_env_456"

    # .json file via @path shorthand in OPENAW_PAT
    json_f = tmp_path / "openaw.json"
    json_f.write_text('{"token": "oaw_pat_json_789"}', encoding="utf-8")
    monkeypatch.delenv("OPENAW_PAT_FILE", raising=False)
    monkeypatch.setenv("OPENAW_PAT", f"@{json_f}")
    assert mod._token() == "oaw_pat_json_789"


def test_end_to_end_calls_send_bearer_and_parse_urls(monkeypatch):
    mod = _load_pack()
    monkeypatch.setenv("OPENAW_PAT", "test-pat-value-not-a-secret")
    monkeypatch.setenv("OPENAW_API_URL", "https://openaw.example.test")
    calls: List[Tuple[str, str, Dict[str, Any]]] = []

    def handler(method: str, url: str, kw: Dict[str, Any]):
        if url.endswith("/api/projects/demo/channels"):
            return _FakeResponse(
                200,
                {
                    "channels": [
                        {"id": "ch_gen", "key": "general", "type": "text"},
                        {"id": "ch_upd", "key": "updates", "type": "forum"},
                    ]
                },
            )
        if url.endswith("/api/channels/ch_gen/messages") and method == "POST":
            return _FakeResponse(201, {"message": {"id": "m1", "body": kw["json"]["body"]}})
        if url.endswith("/api/channels/ch_upd/threads") and method == "POST":
            return _FakeResponse(201, {"thread": {"id": "t1", "title": kw["json"]["title"]}})
        if "/api/invites/tok123/accept" in url:
            return _FakeResponse(200, {"ok": True, "role": "contributor"})
        return _FakeResponse(200, {"ok": True})

    monkeypatch.setattr(mod, "_client_factory", lambda: _FakeClient(calls, handler))

    assert mod.openaw_post("demo", "general", "hello")["ok"] is True
    assert mod.openaw_create_thread("demo", "updates", "Ship v1", "Notes")["ok"] is True
    assert mod.openaw_accept_invite("https://www.openaw.org/#invite=tok123")["ok"] is True
    assert mod.openaw_invites("demo", action="create", role="contributor", max_uses=2)["ok"] is True
    assert mod.openaw_members("demo", action="add", login="@roger", role="contributor")["ok"] is True
    assert mod.openaw_github_studio("demo", action="overview")["ok"] is True
    assert mod.openaw_awflow_plan("demo", workflow="review_pr", target_number=42)["ok"] is True

    assert any(c[1].endswith("/api/invites/tok123/accept") for c in calls)
    assert any(c[1].endswith("/api/projects/demo/awflow") for c in calls)
    assert all(c[2]["headers"]["Authorization"] == "Bearer test-pat-value-not-a-secret" for c in calls)
