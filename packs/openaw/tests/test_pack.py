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


def test_register_registers_all_35_tools():
    mod = _load_pack()
    seen: Dict[str, str] = {}

    class _Reg:
        def register(self, fn, *, name, description, action_class):
            assert callable(fn)
            assert description
            seen[name] = action_class

    count = mod.register(_Reg())
    assert count == len(mod.TOOLS)
    assert count == 40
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


def test_aitherone_and_blog_studio_tools(monkeypatch):
    mod = _load_pack()
    monkeypatch.setenv("OPENAW_PAT", "oaw_pat_test_suite_0001")
    monkeypatch.setenv("OPENAW_API_URL", "https://openaw.example.test")
    calls: List[Tuple[str, str, Dict[str, Any]]] = []

    def handler(method: str, url: str, kw: Dict[str, Any]):
        return _FakeResponse(200, {"ok": True, "method": method, "url": url, "json": kw.get("json")})

    monkeypatch.setattr(mod, "_client_factory", lambda: _FakeClient(calls, handler))

    assert len(mod.TOOLS) == 40
    assert mod.openaw_blog_sites()["ok"] is True
    assert mod.openaw_blog_create_site("Acme Blog", slug="acme", substack_url="https://acme.substack.com")["ok"] is True
    assert mod.openaw_blog_configure_site("acme", website_url="https://blog.acme.dev", hosting_mode="hybrid")["ok"] is True
    assert mod.openaw_one_status("aitherium")["ok"] is True
    assert mod.openaw_one_notebooks("aitherium", action="create", title="Editorial")["ok"] is True
    assert mod.openaw_one_docs("aitherium", action="create", title="Spec", content_md="# Hi")["ok"] is True
    assert mod.openaw_one_propose_edit("doc_1", "Add benchmarks", "# Updated", proposer="lyra")["ok"] is True
    assert mod.openaw_one_promote_to_blog("doc_1", track="journal", author="vera")["ok"] is True
    assert mod.openaw_one_sheets("aitherium", action="create", title="KPIs", cells={"A1": "10", "A2": "=A1*2"})["ok"] is True
    assert mod.openaw_one_sheets("aitherium", action="update_cells", sheet_id="sh_1", cells={"B1": "=SUM(A1:A2)"})["ok"] is True
    assert mod.openaw_one_slides("aitherium", action="create", title="Launch Deck", theme="cobalt")["ok"] is True
    assert mod.openaw_one_databases("aitherium", action="add_row", database_id="db_1", cells={"stream": "Blog"})["ok"] is True
    assert mod.openaw_blog_list(track="engineering")["ok"] is True
    assert mod.openaw_blog_get("awzeal-launch")["ok"] is True
    assert mod.openaw_blog_upsert("my-post", "My Post", track="journal", author="vera")["ok"] is True
    assert mod.openaw_blog_set_track("my-post", "engineering")["ok"] is True
    assert mod.openaw_blog_schedule("my-post", "2026-12-10T17:00:00Z")["ok"] is True
    assert mod.openaw_blog_sync()["ok"] is True

    urls = [c[1] for c in calls]
    assert any(u.endswith("/api/one/docs/doc_1/to-blog") for u in urls)
    assert any(u.endswith("/api/one/sheets/sh_1") for u in urls)
    assert any(u.endswith("/api/one/slides") for u in urls)
    assert any(u.endswith("/api/blogs/sync") for u in urls)


def test_roadmap_tools_create_status_sync_and_update(monkeypatch):
    mod = _load_pack()
    monkeypatch.setenv("OPENAW_PAT", "oaw_pat_test_roadmap_0001")
    monkeypatch.setenv("OPENAW_API_URL", "https://openaw.example.test")
    calls: List[Tuple[str, str, Dict[str, Any]]] = []
    ms_counter = {"n": 0}
    tsk_counter = {"n": 0}

    def handler(method: str, url: str, kw: Dict[str, Any]):
        if method == "POST" and url.endswith("/milestones"):
            ms_counter["n"] += 1
            return _FakeResponse(201, {"milestone": {"id": f"ms_{ms_counter['n']}", **(kw.get("json") or {})}})
        if method == "POST" and url.endswith("/tasks"):
            tsk_counter["n"] += 1
            return _FakeResponse(201, {"task": {"id": f"tsk_{tsk_counter['n']}", **(kw.get("json") or {})}})
        if method == "GET" and url.endswith("/milestones"):
            return _FakeResponse(200, {"milestones": [{"id": "ms_1", "title": "Q1 2027", "due_date": "2027-03-31"}]})
        if method == "GET" and url.endswith("/tasks"):
            return _FakeResponse(200, {
                "project": "awlang",
                "repo": "Aitherium/awlang",
                "tasks": [
                    {"id": "tsk_1", "title": "GPU logit masking", "status": "done", "milestone_id": "ms_1"},
                    {"id": "tsk_2", "title": "KV slot forking", "status": "open", "milestone_id": "ms_1"},
                ],
            })
        return _FakeResponse(200, {"ok": True, "url": url, "json": kw.get("json")})

    monkeypatch.setattr(mod, "_client_factory", lambda: _FakeClient(calls, handler))

    md = """# awlang 2027 Roadmap
## Q1 2027 — Silicon & v1.0
- [x] Ship awlangc v0.8
- [ ] Wire GPU logit masks into libawzeal_cuda.so
## Q2 2027 — Generational Refs
| Milestone | Scope |
| --- | --- |
| v1.1 Generational Refs | Safe mutable state without lifetimes |
"""
    created = mod.openaw_roadmap_create("awlang", title="awlang 2027 Roadmap", roadmap_markdown=md)
    assert created["ok"] is True
    assert created["data"]["milestones_created"] == 2
    assert created["data"]["tasks_created"] == 3
    assert created["data"]["doc_synced"] is True

    status = mod.openaw_roadmap_status("awlang")
    assert status["ok"] is True
    assert status["data"]["total_tasks"] == 2
    assert status["data"]["completed_tasks"] == 1
    assert status["data"]["completion_pct"] == 50.0
    assert status["data"]["milestones"][0]["completion_pct"] == 50.0

    synced = mod.openaw_roadmap_sync_github("awlang", repo="Aitherium/awlang", pull_gh_prs=False)
    assert synced["ok"] is True

    upd = mod.openaw_roadmap_update_task("awlang", "tsk_2", status="done", check_title="cargo test 24/24")
    assert upd["ok"] is True

    urls = [c[1] for c in calls]
    assert any(u.endswith("/api/projects/awlang/milestones") for u in urls)
    assert any(u.endswith("/api/projects/awlang/tasks/sync-github") for u in urls)
    assert any(u.endswith("/api/projects/awlang/docs/sync-github") for u in urls)
    assert any(u.endswith("/api/projects/awlang/tasks/tsk_2/checks") for u in urls)
