"""openAW tool pack — agent tools for the openAW REST API and MCP workspace.

Thirteen tools over the openAW REST API (default ``https://www.openaw.org``):

    openaw_me              inspect current signed-in user and linked GitHub handle
    openaw_projects        list public projects plus private projects you belong to
    openaw_create_project  create a private, unlisted, or public project
    openaw_update_project  update description, repo, visibility, or policies
    openaw_channels        list channels in a project
    openaw_read            read recent messages or threads from a channel
    openaw_get_thread      read a thread and its full discussion
    openaw_post            post a chat message or reply to a thread
    openaw_create_thread   publish an update, roadmap item, or RFC in a forum channel
    openaw_search          search accessible public and private projects
    openaw_invites         list active invites or mint a new shareable invite link
    openaw_accept_invite   join a project using an invite token
    openaw_members         list project members or add a member by @login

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
        prof = AuthStore().get_active_profile() or {}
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
    headers: Dict[str, str] = {"Accept": "application/json", "User-Agent": "awpack-openaw/0.2.0"}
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


def openaw_create_project(
    name: str,
    visibility: str = "private",
    description: str = "",
    repo: str = "",
    slug: str = "",
) -> dict:
    """Create an openAW project with starter channels and yourself as owner.
    visibility: private | unlisted | public. repo: optional GitHub owner/name."""
    body: Dict[str, Any] = {
        "name": name,
        "visibility": visibility,
        "description": description,
    }
    if repo:
        body["repo"] = repo
    if slug:
        body["slug"] = slug
    return _call("POST", "/api/projects", auth_required=True, json=body)


def openaw_update_project(
    project: str,
    description: Optional[str] = None,
    repo: Optional[str] = None,
    visibility: Optional[str] = None,
    join_policy: Optional[str] = None,
    discussion_policy: Optional[str] = None,
) -> dict:
    """Update settings on an openAW project you lead or own (visibility, join_policy,
    discussion_policy, description, or GitHub repo)."""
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
}


def register(registry: Any) -> int:
    """Register all thirteen openAW tools on an adk ToolRegistry. Returns the count."""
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
