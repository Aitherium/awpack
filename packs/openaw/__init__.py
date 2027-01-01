"""openAW tool pack — agent tools for the openAW REST API and MCP workspace.

Thirty-five tools over the openAW REST API (default ``https://www.openaw.org``):

    openaw_me                   inspect current signed-in user and linked GitHub handle
    openaw_projects             list public projects plus private projects you belong to
    openaw_create_project       create a private, unlisted, or public project
    openaw_update_project       update description, repo, visibility, or policies
    openaw_channels             list channels in a project
    openaw_read                 read recent messages or threads from a channel
    openaw_get_thread           read a thread and its full discussion
    openaw_post                 post a chat message or reply to a thread
    openaw_create_thread        publish an update, roadmap item, or RFC in a forum channel
    openaw_search               search accessible public and private projects
    openaw_recall               recall indexed web searches and Deep Research beliefs
    openaw_edge_runtime         inspect the 4-tier awzeal Cloud Edge & GHA compute runtime
    openaw_github_studio        sync GitHub Issues/PRs/Releases or create Issue/PR threads
    openaw_awflow_plan          generate an ADAC-style Git & awflow execution bundle
    openaw_awflow_run           execute a deterministic multi-seat awflow pipeline live
    openaw_invites              list active invites or mint a new shareable invite link
    openaw_accept_invite        join a project using an invite token
    openaw_members              list project members or add a member by @login
    openaw_one_status           inspect AitherOne Office Suite status and connected spirits
    openaw_one_notebooks        list or create AitherOne collaborative notebooks
    openaw_one_docs             list, read, create, or update AitherOne documents
    openaw_one_propose_edit     file a tracked-change Markdown proposal on a document
    openaw_one_promote_to_blog  promote an AitherOne document into Dual-Blog Studio
    openaw_one_sheets           manage AitherOne Sheets with live formulas
    openaw_one_slides           manage AitherOne Slides and Presenter Mode decks
    openaw_one_databases        manage AitherOne structured tables and typed rows
    openaw_blog_sites           list Dual-Blog publications on openAW
    openaw_blog_create_site     create a Dual-Blog publication on openAW
    openaw_blog_configure_site  configure hosting mode, Substack sync, RSS, or webhooks
    openaw_blog_list            list blog posts in a Dual-Blog Studio publication
    openaw_blog_get             fetch a single blog post with body and sync state
    openaw_blog_upsert          create or update a blog post in a publication
    openaw_blog_set_track       move a post between engineering and journal tracks
    openaw_blog_schedule        schedule or publish a Dual-Blog Studio post
    openaw_blog_sync            trigger a live RSS + Substack archive sync

Authentication:
    Set ``OPENAW_PAT`` (an ``oaw_pat_...`` Personal Access Token from
    https://www.openaw.org -> Account -> API / MCP tokens). Public reads work
    without a token; private projects and all write calls require a token with
    the ``read write`` scope. Optional ``OPENAW_API_URL`` overrides the host.
"""

from __future__ import annotations

import logging
import os
import urllib.parse
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger("awpack.openaw")

DEFAULT_BASE_URL = "https://www.openaw.org"
TIMEOUT_S = 15.0


def _base_url() -> str:
    return (os.environ.get("OPENAW_API_URL") or DEFAULT_BASE_URL).rstrip("/")


def _read_token_file(path_str: str) -> str:
    """Read an OPENAW_PAT token from a plain text, .env, or .json file."""
    import json as _json
    from pathlib import Path as _Path

    p = _Path(path_str).expanduser()
    if not p.is_file():
        return ""
    try:
        raw = p.read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""
    if not raw:
        return ""
    if raw.startswith("{"):
        try:
            obj = _json.loads(raw)
            if isinstance(obj, dict):
                for key in ("OPENAW_PAT", "token", "pat", "value"):
                    val = obj.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
        except ValueError:
            pass
    for ln in raw.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("export "):
            ln = ln[len("export "):].strip()
        if "=" in ln:
            k, v = ln.split("=", 1)
            if k.strip() in ("OPENAW_PAT", "OPENAW_TOKEN", "token", "pat"):
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                    v = v[1:-1]
                return v.strip()
        else:
            return ln
    return ""


def _token() -> str:
    """Resolve OPENAW_PAT from env, @file/OPENAW_PAT_FILE, adk secret keyring, or default file."""
    env_val = (os.environ.get("OPENAW_PAT") or "").strip()
    if env_val:
        if env_val.startswith("@"):
            return _read_token_file(env_val[1:])
        return env_val

    file_env = (os.environ.get("OPENAW_PAT_FILE") or "").strip()
    if file_env:
        tok = _read_token_file(file_env)
        if tok:
            return tok

    # Fallback: adk encrypted local keyring (`adk secret set OPENAW_PAT --from-file <file>`)
    try:
        from adk.builtin_tools import secret_get  # type: ignore[import-not-found]
        res = secret_get("OPENAW_PAT")
        if isinstance(res, str) and res.strip() and not res.strip().startswith("{"):
            return res.strip()
    except Exception:
        pass

    # Fallback: conventional downloaded token file paths
    for default_path in ("~/.aitheros/openaw.pat", "~/.config/openaw/token"):
        tok = _read_token_file(default_path)
        if tok:
            return tok

    # Fallback: RFC 8628 device-flow Bearer token from `adk login` (AitherIdentity)
    try:
        from adk.auth import AuthStore  # type: ignore[import-not-found]
        store = AuthStore()
        candidates = []
        active = store.get_active_profile()
        if isinstance(active, dict):
            candidates.append(active)
        if hasattr(store, "list_profiles"):
            profs = store.list_profiles()
            if isinstance(profs, dict):
                idp = profs.get("idp.aitherium.com")
                if isinstance(idp, dict):
                    candidates.insert(0, idp)
        for prof in candidates:
            endpoint = str(prof.get("endpoint") or "").strip().lower()
            access_tok = str(prof.get("access_token") or "").strip()
            if access_tok and endpoint != "local":
                return access_tok
    except Exception:
        pass
    return ""


#: Seam for tests: returns an httpx-compatible client with ``request(method, url, **kw)``.
_client_factory: Callable[[], Any] = lambda: __import__("httpx").Client(timeout=TIMEOUT_S)  # noqa: E731


def _call(
    method: str,
    path: str,
    *,
    auth_required: bool = False,
    params: Optional[Dict[str, Any]] = None,
    json: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    headers: Dict[str, str] = {"Accept": "application/json", "User-Agent": "awpack-openaw/0.3.1"}
    tok = _token()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    elif auth_required:
        return {
            "ok": False,
            "status": 401,
            "error": (
                "Not authenticated to openAW. Run `adk login` (RFC 8628 device flow), "
                f"or download a PAT at {_base_url()} (Account -> API / MCP tokens) and run "
                "`adk secret set OPENAW_PAT --from-file <downloaded-file>`."
            ),
        }
    url = f"{_base_url()}{path}"
    try:
        with _client_factory() as client:
            resp = client.request(method, url, headers=headers, params=params, json=json)
    except Exception as exc:  # noqa: BLE001 - surface transport errors cleanly to the agent
        return {"ok": False, "status": 0, "error": f"{type(exc).__name__}: {exc}"}
    try:
        body = resp.json()
    except ValueError:
        body = {"message": resp.text[:300]}
    if resp.status_code >= 400:
        err = body.get("error") if isinstance(body, dict) else body
        if isinstance(err, dict):
            msg = err.get("message") or err.get("code") or str(err)
        else:
            msg = str(err or body)
        return {"ok": False, "status": resp.status_code, "error": msg}
    return {"ok": True, "status": resp.status_code, "data": body}


def _resolve_channel(project: str, channel: str) -> tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    slug = urllib.parse.quote(project.strip(), safe="")
    res = _call("GET", f"/api/projects/{slug}/channels", auth_required=False)
    if not res.get("ok"):
        return None, res
    channels = (res.get("data") or {}).get("channels") or []
    key = channel.strip().lower()
    for ch in channels:
        if str(ch.get("key", "")).lower() == key or str(ch.get("id", "")) == channel.strip():
            return ch, None
    return None, {"ok": False, "status": 404, "error": f"Channel '{channel}' not found in '{project}'"}


def openaw_me() -> dict:
    """Return the authenticated openAW user profile and linked GitHub account status."""
    return _call("GET", "/api/me", auth_required=True)


def openaw_projects() -> dict:
    """List public openAW projects plus any private projects you belong to."""
    return _call("GET", "/api/projects", auth_required=False)


_WORLD_LINK_KEYS = ("workspace_slug", "town_parcel", "relay_channel")


def _put_world_fields(
    body: Dict[str, Any],
    group_kind: Optional[str],
    world_link: Any,
) -> Optional[Dict[str, Any]]:
    """Add group_kind / world_link to a project request body. None is not sent,
    and neither is an empty group_kind. Returns an error result when world_link
    is malformed, else None."""
    if group_kind:
        body["group_kind"] = group_kind
    not_an_object = {"ok": False, "status": 400, "error": "world_link must be an object"}
    if isinstance(world_link, str):
        # A tool schema can advertise this argument as a string, so a caller that
        # follows it sends the object as JSON text. "" and "null" mean not given.
        if not world_link.strip():
            return None
        import json as _json

        try:
            world_link = _json.loads(world_link)
        except ValueError:
            return not_an_object
    if world_link is None:
        return None
    if not isinstance(world_link, dict):
        return not_an_object
    unknown = [str(k) for k in world_link if k not in _WORLD_LINK_KEYS]
    if unknown:
        allowed = ", ".join(_WORLD_LINK_KEYS)
        return {
            "ok": False,
            "status": 400,
            "error": f"world_link has unknown key(s) {', '.join(unknown)}; allowed: {allowed}",
        }
    # The API merges an object into the stored link, so an empty object would
    # change nothing there: JSON null is what removes the link.
    body["world_link"] = dict(world_link) if world_link else None
    return None


def openaw_create_project(
    name: str,
    visibility: str = "private",
    description: str = "",
    repo: str = "",
    slug: str = "",
    group_kind: Optional[str] = None,
    world_link: Optional[Dict[str, Any]] = None,
) -> dict:
    """Create an openAW project with starter channels and yourself as owner.
    visibility: private | unlisted | public. repo: optional GitHub owner/name.
    group_kind: community | team | family.
    world_link: object (or its JSON text) with workspace_slug, town_parcel, relay_channel."""
    body: Dict[str, Any] = {
        "name": name,
        "visibility": visibility,
        "description": description,
    }
    if repo:
        body["repo"] = repo
    if slug:
        body["slug"] = slug
    err = _put_world_fields(body, group_kind, world_link)
    if err:
        return err
    return _call("POST", "/api/projects", auth_required=True, json=body)


def openaw_update_project(
    project: str,
    description: Optional[str] = None,
    repo: Optional[str] = None,
    visibility: Optional[str] = None,
    join_policy: Optional[str] = None,
    discussion_policy: Optional[str] = None,
    group_kind: Optional[str] = None,
    world_link: Optional[Dict[str, Any]] = None,
) -> dict:
    """Update settings on an openAW project you lead or own (visibility, join_policy,
    discussion_policy, description, GitHub repo, group_kind, or world_link).
    group_kind (owner only): community | team | family.
    world_link: object (or its JSON text) with workspace_slug, town_parcel, relay_channel.
    Given world_link keys are merged into the stored link, a key set to "" is
    removed, and {} clears the whole link."""
    body: Dict[str, Any] = {}
    for k, v in (
        ("description", description),
        ("repo", repo),
        ("visibility", visibility),
        ("join_policy", join_policy),
        ("discussion_policy", discussion_policy),
    ):
        if v is not None:
            body[k] = v
    err = _put_world_fields(body, group_kind, world_link)
    if err:
        return err
    if not body:
        return {"ok": False, "status": 400, "error": "Provide at least one field to update"}
    slug = urllib.parse.quote(project.strip(), safe="")
    return _call("PATCH", f"/api/projects/{slug}", auth_required=True, json=body)


def openaw_channels(project: str) -> dict:
    """List all channels (chat, updates, roadmap, RFCs, GitHub feed) of a project slug."""
    slug = urllib.parse.quote(project.strip(), safe="")
    return _call("GET", f"/api/projects/{slug}/channels", auth_required=False)


def openaw_read(project: str, channel: str = "general", limit: int = 20) -> dict:
    """Read recent messages from a chat channel, or threads from a forum/feed channel."""
    ch, err = _resolve_channel(project, channel)
    if err:
        return err
    assert ch is not None
    lim = max(1, min(50, int(limit)))
    cid = urllib.parse.quote(str(ch["id"]), safe="")
    if ch.get("type") in ("forum", "feed"):
        return _call("GET", f"/api/channels/{cid}/threads", params={"limit": lim})
    return _call("GET", f"/api/channels/{cid}/messages", params={"limit": lim})


def openaw_get_thread(thread_id: str) -> dict:
    """Fetch a single openAW thread (update, roadmap item, RFC, or repo thread) with replies."""
    tid = urllib.parse.quote(thread_id.strip(), safe="")
    return _call("GET", f"/api/threads/{tid}", auth_required=False)


def openaw_post(project: str, channel: str, body: str, thread_id: str = "") -> dict:
    """Post a chat message into a project channel, or reply inside an existing thread_id."""
    if thread_id:
        tid = urllib.parse.quote(thread_id.strip(), safe="")
        return _call("POST", f"/api/threads/{tid}/messages", auth_required=True, json={"body": body})
    ch, err = _resolve_channel(project, channel)
    if err:
        return err
    assert ch is not None
    cid = urllib.parse.quote(str(ch["id"]), safe="")
    return _call("POST", f"/api/channels/{cid}/messages", auth_required=True, json={"body": body})


def openaw_create_thread(
    project: str,
    channel: str,
    title: str,
    body: str = "",
    tags: Optional[List[str]] = None,
    lane: str = "",
) -> dict:
    """Create a thread in a forum channel (e.g. updates, roadmap, rfcs).
    lane applies to roadmap channels: now | next | later."""
    ch, err = _resolve_channel(project, channel)
    if err:
        return err
    assert ch is not None
    cid = urllib.parse.quote(str(ch["id"]), safe="")
    payload: Dict[str, Any] = {"title": title, "body": body, "tags": list(tags or [])}
    if lane:
        payload["lane"] = lane
    return _call("POST", f"/api/channels/{cid}/threads", auth_required=True, json=payload)


def openaw_search(query: str, project: str = "") -> dict:
    """Search threads and messages across public projects and private projects you belong to."""
    params: Dict[str, Any] = {"q": query}
    if project:
        params["project"] = project.strip()
    return _call("GET", "/api/search", auth_required=False, params=params)


def openaw_recall(query: str, limit: int = 10) -> dict:
    """Recall indexed web searches & Deep Research beliefs from Cloudflare Edge D1 + AitherWorldModel."""
    lim = max(1, min(50, int(limit)))
    return _call("GET", "/api/recall", auth_required=False, params={"q": query.strip(), "limit": lim})


def openaw_edge_runtime(workflow_tier: str = "", project: str = "openaw") -> dict:
    """Inspect openAW's 4-tier awzeal Cloud Edge & GitHub Actions compute runtime (or fetch workflow YAML when workflow_tier='public'|'enterprise')."""
    res = _call("GET", "/api/edge-runtime", auth_required=False)
    if workflow_tier in ("public", "enterprise") and res.get("ok"):
        try:
            with _client_factory() as client:
                wf = client.request(
                    "GET",
                    f"{_base_url()}/api/edge-runtime/workflow.yml",
                    params={"tier": workflow_tier, "project": project.strip() or "openaw"},
                )
                if wf.status_code == 200:
                    res["data"]["workflow_yaml"] = wf.text
        except Exception:  # noqa: BLE001
            pass
    return res


def openaw_github_studio(
    project: str = "openaw",
    action: str = "overview",
    kind: str = "Issue",
    title: str = "",
    body: str = "",
    branch: str = "",
    labels: Optional[List[str]] = None,
) -> dict:
    """ADAC-style GitHub Project Studio for openAW: inspect overview + plain-English Git glossary, sync live GitHub Issues/PRs/Releases, or create an Issue/PR thread with copyable git/gh/awflow commands.
    action: overview | sync | create."""
    slug = urllib.parse.quote((project or "openaw").strip(), safe="")
    act = (action or "overview").strip().lower()
    if act == "overview":
        return _call("GET", f"/api/projects/{slug}/github/overview", auth_required=False)
    if act == "sync":
        return _call("POST", f"/api/projects/{slug}/github/sync", auth_required=True, json={})
    if act == "create":
        if not title.strip():
            return {"ok": False, "status": 400, "error": "title is required when action='create'"}
        return _call(
            "POST",
            f"/api/projects/{slug}/github/issues",
            auth_required=True,
            json={
                "kind": "PR" if kind.upper() == "PR" else "Issue",
                "title": title.strip(),
                "body": body,
                "branch": branch,
                "labels": list(labels or []),
            },
        )
    return {"ok": False, "status": 400, "error": "action must be overview, sync, or create"}


def openaw_awflow_plan(
    project: str = "openaw",
    workflow: str = "triage_issues",
    target_number: int = 0,
    title: str = "",
    branch: str = "",
    budget_tokens: int = 150000,
) -> dict:
    """Generate an ADAC-style Git & awflow execution bundle (plain-English flag breakdown, git/gh CLI, awgit concurrent CLI, and deterministic journaled Python awflow script).
    workflow: sync_repo | create_issue | start_branch | save_progress | propose_pr | triage_issues | review_pr | release_notes."""
    slug = urllib.parse.quote((project or "openaw").strip(), safe="")
    payload: Dict[str, Any] = {
        "workflow": workflow.strip() or "triage_issues",
        "budget_tokens": max(10000, min(2000000, int(budget_tokens))),
    }
    if target_number > 0:
        payload["target_number"] = int(target_number)
    if title.strip():
        payload["title"] = title.strip()
    if branch.strip():
        payload["branch"] = branch.strip()
    return _call("POST", f"/api/projects/{slug}/awflow", auth_required=False, json=payload)


def openaw_awflow_run(
    project: str = "openaw",
    workflow: str = "review_pr",
    target_number: int = 0,
    budget_tokens: int = 120000,
    post_to_channel: bool = False,
    dispatch_github_action: bool = False,
) -> dict:
    """Execute a deterministic multi-seat awflow pipeline live on openAW/AitherOS with per-seat findings, token budget accounting, .jsonl replay journal, optional #github thread post, and optional GitHub Actions workflow_dispatch."""
    slug = urllib.parse.quote((project or "openaw").strip(), safe="")
    payload: Dict[str, Any] = {
        "workflow": workflow.strip() or "review_pr",
        "budget_tokens": max(10000, min(2000000, int(budget_tokens))),
        "post_to_channel": bool(post_to_channel),
        "dispatch_github_action": bool(dispatch_github_action),
    }
    if target_number > 0:
        payload["target_number"] = int(target_number)
    need_auth = bool(post_to_channel or dispatch_github_action)
    return _call("POST", f"/api/projects/{slug}/awflow/run", auth_required=need_auth, json=payload)


def openaw_invites(
    project: str,
    action: str = "list",
    role: str = "contributor",
    max_uses: int = 1,
    expires_in_days: int = 7,
    invite_id: str = "",
) -> dict:
    """Manage project invite links (leads/owners).
    action: list | create | revoke. role: member | contributor | lead."""
    slug = urllib.parse.quote(project.strip(), safe="")
    act = (action or "list").strip().lower()
    if act == "list":
        return _call("GET", f"/api/projects/{slug}/invites", auth_required=True)
    if act == "create":
        return _call(
            "POST",
            f"/api/projects/{slug}/invites",
            auth_required=True,
            json={
                "role": role,
                "max_uses": max(1, min(100, int(max_uses))),
                "expires_in_days": max(1, min(90, int(expires_in_days))),
            },
        )
    if act == "revoke":
        if not invite_id:
            return {"ok": False, "status": 400, "error": "invite_id is required when action='revoke'"}
        iid = urllib.parse.quote(invite_id.strip(), safe="")
        return _call("DELETE", f"/api/projects/{slug}/invites/{iid}", auth_required=True)
    return {"ok": False, "status": 400, "error": "action must be list, create, or revoke"}


def openaw_accept_invite(token: str) -> dict:
    """Accept an openAW project invite token (the value after #invite=) to join a private project."""
    raw = token.strip()
    if "#invite=" in raw:
        raw = raw.split("#invite=", 1)[1].strip()
    tok = urllib.parse.quote(raw, safe="")
    return _call("POST", f"/api/invites/{tok}/accept", auth_required=True, json={})


def openaw_members(
    project: str,
    action: str = "list",
    login: str = "",
    role: str = "contributor",
) -> dict:
    """List, add, promote, or remove members of an openAW project.
    action: list | add | role | remove."""
    slug = urllib.parse.quote(project.strip(), safe="")
    act = (action or "list").strip().lower()
    if act == "list":
        return _call("GET", f"/api/projects/{slug}/members", auth_required=False)
    handle = login.strip().lstrip("@")
    if not handle:
        return {"ok": False, "status": 400, "error": f"login is required when action='{act}'"}
    if act == "add":
        return _call("POST", f"/api/projects/{slug}/members", auth_required=True, json={"login": handle, "role": role})
    enc = urllib.parse.quote(handle, safe="")
    if act == "role":
        return _call("PATCH", f"/api/projects/{slug}/members/{enc}", auth_required=True, json={"role": role})
    if act == "remove":
        return _call("DELETE", f"/api/projects/{slug}/members/{enc}", auth_required=True)
    return {"ok": False, "status": 400, "error": "action must be list, add, role, or remove"}


# ── AitherOne Microsoft Office Suite tools (Docs, Sheets, Slides, Notebooks, Tables, Proposals) ──


def openaw_one_status(project: str = "aitherium") -> dict:
    """Inspect AitherOne Office Suite status, counts (docs, sheets, slides, notebooks, tables, proposals, blogs), and connected spirits for a workspace."""
    return _call("GET", "/api/one/status", auth_required=False, params={"project": (project or "aitherium").strip()})


def openaw_one_notebooks(
    project: str = "aitherium",
    action: str = "list",
    title: str = "",
    description: str = "",
    icon: str = "📓",
) -> dict:
    """List or create AitherOne collaborative notebooks in an openAW workspace (e.g. 'aitherium' or 'openaw').
    action: list | create."""
    proj = (project or "aitherium").strip()
    act = (action or "list").strip().lower()
    if act == "list":
        return _call("GET", "/api/one/notebooks", auth_required=False, params={"project": proj})
    if act == "create":
        if not title.strip():
            return {"ok": False, "status": 400, "error": "title is required when action='create'"}
        return _call(
            "POST",
            "/api/one/notebooks",
            auth_required=True,
            json={"project": proj, "title": title.strip(), "description": description, "icon": icon},
        )
    return {"ok": False, "status": 400, "error": "action must be list or create"}


def openaw_one_docs(
    project: str = "aitherium",
    action: str = "list",
    doc_id: str = "",
    title: str = "",
    content_md: str = "",
    summary: str = "",
    q: str = "",
) -> dict:
    """List, read, create, or update AitherOne documents (unified with openAW Docs).
    action: list | get | create | update."""
    proj = (project or "aitherium").strip()
    act = (action or "list").strip().lower()
    if act == "list":
        params: Dict[str, Any] = {"project": proj}
        if q.strip():
            params["q"] = q.strip()
        return _call("GET", "/api/one/docs", auth_required=False, params=params)
    if act == "get":
        if not doc_id.strip():
            return {"ok": False, "status": 400, "error": "doc_id is required when action='get'"}
        return _call("GET", f"/api/one/docs/{urllib.parse.quote(doc_id.strip(), safe='')}", auth_required=False)
    if act == "create":
        if not title.strip():
            return {"ok": False, "status": 400, "error": "title is required when action='create'"}
        return _call(
            "POST",
            "/api/one/docs",
            auth_required=True,
            json={"project": proj, "title": title.strip(), "content_md": content_md},
        )
    if act == "update":
        if not doc_id.strip():
            return {"ok": False, "status": 400, "error": "doc_id is required when action='update'"}
        payload: Dict[str, Any] = {"summary": summary or "Updated via openaw pack"}
        if title.strip():
            payload["title"] = title.strip()
        if content_md:
            payload["content_md"] = content_md
        return _call(
            "PUT",
            f"/api/one/docs/{urllib.parse.quote(doc_id.strip(), safe='')}",
            auth_required=True,
            json=payload,
        )
    return {"ok": False, "status": 400, "error": "action must be list, get, create, or update"}


def openaw_one_propose_edit(
    doc_id: str,
    summary: str,
    proposed_md: str,
    proposer: str = "vera",
) -> dict:
    """File a tracked-change Markdown proposal on an AitherOne document for human 1-click Accept/Reject (never silently overwrites)."""
    if not doc_id.strip() or not summary.strip() or not proposed_md:
        return {"ok": False, "status": 400, "error": "doc_id, summary, and proposed_md are required"}
    did = urllib.parse.quote(doc_id.strip(), safe="")
    return _call(
        "POST",
        f"/api/one/docs/{did}/proposals",
        auth_required=True,
        json={"summary": summary.strip(), "proposed_md": proposed_md, "proposer": (proposer or "vera").strip()},
    )


def openaw_one_promote_to_blog(
    doc_id: str,
    track: str = "",
    status: str = "draft",
    scheduled_for: str = "",
    author: str = "vera",
    tags: Optional[List[str]] = None,
) -> dict:
    """Promote an AitherOne document directly into openAW Dual-Blog Studio (/blogs) on the Engineering or Journal track."""
    if not doc_id.strip():
        return {"ok": False, "status": 400, "error": "doc_id is required"}
    did = urllib.parse.quote(doc_id.strip(), safe="")
    payload: Dict[str, Any] = {"status": status or "draft", "author": author or "vera"}
    if track.strip():
        payload["track"] = track.strip()
    if scheduled_for.strip():
        payload["scheduled_for"] = scheduled_for.strip()
    if tags:
        payload["tags"] = list(tags)
    return _call("POST", f"/api/one/docs/{did}/to-blog", auth_required=True, json=payload)


def openaw_one_sheets(
    project: str = "aitherium",
    action: str = "list",
    sheet_id: str = "",
    title: str = "",
    description: str = "",
    cells: Optional[Dict[str, Any]] = None,
) -> dict:
    """Manage AitherOne Sheets (Excel replacement with live formulas =SUM, =AVERAGE, =IF, =ROUND).
    action: list | get | create | update_cells."""
    proj = (project or "aitherium").strip()
    act = (action or "list").strip().lower()
    if act == "list":
        return _call("GET", "/api/one/sheets", auth_required=False, params={"project": proj})
    if act == "get":
        if not sheet_id.strip():
            return {"ok": False, "status": 400, "error": "sheet_id is required when action='get'"}
        return _call("GET", f"/api/one/sheets/{urllib.parse.quote(sheet_id.strip(), safe='')}", auth_required=False)
    if act == "create":
        if not title.strip():
            return {"ok": False, "status": 400, "error": "title is required when action='create'"}
        return _call(
            "POST",
            "/api/one/sheets",
            auth_required=True,
            json={"project": proj, "title": title.strip(), "description": description, "cells": dict(cells or {})},
        )
    if act == "update_cells":
        if not sheet_id.strip():
            return {"ok": False, "status": 400, "error": "sheet_id is required when action='update_cells'"}
        payload: Dict[str, Any] = {"merge_cells": dict(cells or {})}
        if title.strip():
            payload["title"] = title.strip()
        return _call(
            "PUT",
            f"/api/one/sheets/{urllib.parse.quote(sheet_id.strip(), safe='')}",
            auth_required=True,
            json=payload,
        )
    return {"ok": False, "status": 400, "error": "action must be list, get, create, or update_cells"}


def openaw_one_slides(
    project: str = "aitherium",
    action: str = "list",
    deck_id: str = "",
    title: str = "",
    description: str = "",
    theme: str = "obsidian",
    slides: Optional[List[Dict[str, Any]]] = None,
) -> dict:
    """Manage AitherOne Slides (PowerPoint replacement with Obsidian themes & Presenter Mode).
    action: list | get | create | update."""
    proj = (project or "aitherium").strip()
    act = (action or "list").strip().lower()
    if act == "list":
        return _call("GET", "/api/one/slides", auth_required=False, params={"project": proj})
    if act == "get":
        if not deck_id.strip():
            return {"ok": False, "status": 400, "error": "deck_id is required when action='get'"}
        return _call("GET", f"/api/one/slides/{urllib.parse.quote(deck_id.strip(), safe='')}", auth_required=False)
    if act == "create":
        if not title.strip():
            return {"ok": False, "status": 400, "error": "title is required when action='create'"}
        payload: Dict[str, Any] = {"project": proj, "title": title.strip(), "description": description, "theme": theme or "obsidian"}
        if slides is not None:
            payload["slides"] = list(slides)
        return _call("POST", "/api/one/slides", auth_required=True, json=payload)
    if act == "update":
        if not deck_id.strip():
            return {"ok": False, "status": 400, "error": "deck_id is required when action='update'"}
        payload = {}
        if title.strip():
            payload["title"] = title.strip()
        if description:
            payload["description"] = description
        if theme:
            payload["theme"] = theme
        if slides is not None:
            payload["slides"] = list(slides)
        return _call("PUT", f"/api/one/slides/{urllib.parse.quote(deck_id.strip(), safe='')}", auth_required=True, json=payload)
    return {"ok": False, "status": 400, "error": "action must be list, get, create, or update"}


def openaw_one_databases(
    project: str = "aitherium",
    action: str = "list",
    database_id: str = "",
    name: str = "",
    columns: Optional[List[Dict[str, Any]]] = None,
    cells: Optional[Dict[str, Any]] = None,
) -> dict:
    """List/create AitherOne structured tables and read/append typed rows.
    action: list | create | rows | add_row."""
    proj = (project or "aitherium").strip()
    act = (action or "list").strip().lower()
    if act == "list":
        return _call("GET", "/api/one/databases", auth_required=False, params={"project": proj})
    if act == "create":
        if not name.strip():
            return {"ok": False, "status": 400, "error": "name is required when action='create'"}
        payload: Dict[str, Any] = {"project": proj, "name": name.strip()}
        if columns:
            payload["columns"] = list(columns)
        return _call("POST", "/api/one/databases", auth_required=True, json=payload)
    if not database_id.strip():
        return {"ok": False, "status": 400, "error": f"database_id is required when action='{act}'"}
    did = urllib.parse.quote(database_id.strip(), safe="")
    if act == "rows":
        return _call("GET", f"/api/one/databases/{did}/rows", auth_required=False)
    if act == "add_row":
        return _call("POST", f"/api/one/databases/{did}/rows", auth_required=True, json={"cells": dict(cells or {})})
    return {"ok": False, "status": 400, "error": "action must be list, create, rows, or add_row"}


# ── Dual-Blog Studio tools (Multi-Tenant Publications + Engineering vs. Journal + Substack CMS) ──


def openaw_blog_sites() -> dict:
    """List all Dual-Blog publications on openAW (hosted URLs /b/<slug>, Substack RSS import URLs, JSON Feed 1.1 URLs)."""
    return _call("GET", "/api/blogs/sites", auth_required=False)


def openaw_blog_create_site(
    name: str,
    slug: str = "",
    description: str = "",
    project_slug: str = "",
    hosting_mode: str = "openaw_hosted",
    website_url: str = "",
    import_rss_url: str = "",
    substack_url: str = "",
    substack_track: str = "journal",
    eng_label: str = "Engineering",
    journal_label: str = "Journal",
    publish_webhook_url: str = "",
    github_repo: str = "",
) -> dict:
    """Self-serve create your own Dual-Blog publication on openAW (hosted free at /b/<slug>, connected to Substack via RSS, or headless JSON Feed + webhook for your own website)."""
    if not name.strip():
        return {"ok": False, "status": 400, "error": "name is required"}
    payload: Dict[str, Any] = {
        "name": name.strip(),
        "description": description,
        "hosting_mode": hosting_mode or "openaw_hosted",
        "substack_track": substack_track or "journal",
        "eng_label": eng_label or "Engineering",
        "journal_label": journal_label or "Journal",
    }
    if slug.strip():
        payload["slug"] = slug.strip()
    if project_slug.strip():
        payload["project_slug"] = project_slug.strip()
    if website_url.strip():
        payload["website_url"] = website_url.strip()
    if import_rss_url.strip():
        payload["import_rss_url"] = import_rss_url.strip()
    if substack_url.strip():
        payload["substack_url"] = substack_url.strip()
    if publish_webhook_url.strip():
        payload["publish_webhook_url"] = publish_webhook_url.strip()
    if github_repo.strip():
        payload["github_repo"] = github_repo.strip()
    return _call("POST", "/api/blogs/sites", auth_required=True, json=payload)


def openaw_blog_configure_site(
    site: str,
    name: Optional[str] = None,
    description: Optional[str] = None,
    hosting_mode: Optional[str] = None,
    website_url: Optional[str] = None,
    import_rss_url: Optional[str] = None,
    substack_url: Optional[str] = None,
    substack_track: Optional[str] = None,
    eng_label: Optional[str] = None,
    journal_label: Optional[str] = None,
    publish_webhook_url: Optional[str] = None,
    github_repo: Optional[str] = None,
) -> dict:
    """Update hosting_mode, website_url, Substack URL/track, RSS import URL, or publish webhook on a publication you own."""
    if not site.strip():
        return {"ok": False, "status": 400, "error": "site slug is required"}
    payload: Dict[str, Any] = {}
    for k, v in (
        ("name", name),
        ("description", description),
        ("hosting_mode", hosting_mode),
        ("website_url", website_url),
        ("import_rss_url", import_rss_url),
        ("substack_url", substack_url),
        ("substack_track", substack_track),
        ("eng_label", eng_label),
        ("journal_label", journal_label),
        ("publish_webhook_url", publish_webhook_url),
        ("github_repo", github_repo),
    ):
        if v is not None:
            payload[k] = v
    return _call("PATCH", f"/api/blogs/sites/{urllib.parse.quote(site.strip(), safe='')}", auth_required=True, json=payload)


def openaw_blog_list(track: str = "", status: str = "", q: str = "", limit: int = 50, site: str = "aitherium") -> dict:
    """List blog posts in openAW Dual-Blog Studio for a publication (`site`, default 'aitherium')."""
    params: Dict[str, Any] = {"limit": max(1, min(200, int(limit))), "site": (site or "aitherium").strip()}
    if track.strip():
        params["track"] = track.strip()
    if status.strip():
        params["status"] = status.strip()
    if q.strip():
        params["q"] = q.strip()
    return _call("GET", "/api/blogs", auth_required=False, params=params)


def openaw_blog_get(slug: str, site: str = "aitherium") -> dict:
    """Fetch a single blog post (including Markdown body, track, and Substack sync state) from Dual-Blog Studio."""
    if not slug.strip():
        return {"ok": False, "status": 400, "error": "slug is required"}
    return _call(
        "GET",
        f"/api/blogs/{urllib.parse.quote(slug.strip(), safe='')}",
        auth_required=False,
        params={"site": (site or "aitherium").strip()},
    )


def openaw_blog_upsert(
    slug: str,
    title: str,
    track: str = "",
    status: str = "draft",
    excerpt: str = "",
    content_md: str = "",
    tags: Optional[List[str]] = None,
    author: str = "vera",
    published_at: str = "",
    substack_sync: str = "",
    site: str = "aitherium",
) -> dict:
    """Create or update a blog post in a Dual-Blog Studio publication (Engineering vs. Journal track)."""
    if not slug.strip() or not title.strip():
        return {"ok": False, "status": 400, "error": "slug and title are required"}
    payload: Dict[str, Any] = {
        "site": (site or "aitherium").strip(),
        "slug": slug.strip(),
        "title": title.strip(),
        "status": status or "draft",
        "excerpt": excerpt,
        "content_md": content_md,
        "author": author or "vera",
        "tags": list(tags or []),
    }
    if track.strip():
        payload["track"] = track.strip()
    if published_at.strip():
        payload["published_at"] = published_at.strip()
    if substack_sync.strip():
        payload["substack_sync"] = substack_sync.strip()
    return _call("POST", "/api/blogs", auth_required=True, json=payload)


def openaw_blog_set_track(slug: str, track: str, substack_sync: str = "", site: str = "aitherium") -> dict:
    """Move a blog post between 'engineering' and 'journal' tracks (and optionally override substack_sync: auto | skip | synced)."""
    if not slug.strip() or not track.strip():
        return {"ok": False, "status": 400, "error": "slug and track are required"}
    payload: Dict[str, Any] = {"track": track.strip()}
    if substack_sync.strip():
        payload["substack_sync"] = substack_sync.strip()
    return _call(
        "PATCH",
        f"/api/blogs/{urllib.parse.quote(slug.strip(), safe='')}",
        auth_required=True,
        params={"site": (site or "aitherium").strip()},
        json=payload,
    )


def openaw_blog_schedule(slug: str, published_at: str, status: str = "scheduled", site: str = "aitherium") -> dict:
    """Schedule (or publish) a Dual-Blog Studio post at an ISO-8601 UTC timestamp."""
    if not slug.strip() or not published_at.strip():
        return {"ok": False, "status": 400, "error": "slug and published_at are required"}
    return _call(
        "PATCH",
        f"/api/blogs/{urllib.parse.quote(slug.strip(), safe='')}",
        auth_required=True,
        params={"site": (site or "aitherium").strip()},
        json={"published_at": published_at.strip(), "status": status or "scheduled"},
    )


def openaw_blog_sync(site: str = "aitherium") -> dict:
    """Trigger a live RSS + Substack archive sync for a publication in openAW Dual-Blog Studio."""
    return _call("POST", "/api/blogs/sync", auth_required=True, json={"site": (site or "aitherium").strip()})


TOOLS = (
    openaw_me,
    openaw_projects,
    openaw_create_project,
    openaw_update_project,
    openaw_channels,
    openaw_read,
    openaw_get_thread,
    openaw_post,
    openaw_create_thread,
    openaw_search,
    openaw_recall,
    openaw_edge_runtime,
    openaw_github_studio,
    openaw_awflow_plan,
    openaw_awflow_run,
    openaw_invites,
    openaw_accept_invite,
    openaw_members,
    openaw_one_status,
    openaw_one_notebooks,
    openaw_one_docs,
    openaw_one_propose_edit,
    openaw_one_promote_to_blog,
    openaw_one_sheets,
    openaw_one_slides,
    openaw_one_databases,
    openaw_blog_sites,
    openaw_blog_create_site,
    openaw_blog_configure_site,
    openaw_blog_list,
    openaw_blog_get,
    openaw_blog_upsert,
    openaw_blog_set_track,
    openaw_blog_schedule,
    openaw_blog_sync,
)

_READ_TOOLS = {
    "openaw_me",
    "openaw_projects",
    "openaw_channels",
    "openaw_read",
    "openaw_get_thread",
    "openaw_search",
    "openaw_recall",
    "openaw_edge_runtime",
    "openaw_awflow_plan",
    "openaw_one_status",
    "openaw_blog_sites",
    "openaw_blog_list",
    "openaw_blog_get",
}


def register(registry: Any) -> int:
    """Register all 35 openAW tools on an adk ToolRegistry. Returns the count."""
    n = 0
    for fn in TOOLS:
        try:
            registry.register(
                fn,
                name=fn.__name__,
                description=(fn.__doc__ or "").strip(),
                action_class="read" if fn.__name__ in _READ_TOOLS else "write",
            )
            n += 1
        except Exception as exc:  # noqa: BLE001 - one refusal must not kill agent boot
            logger.warning("openaw: could not register %s (%s)", fn.__name__, exc)
    return n
