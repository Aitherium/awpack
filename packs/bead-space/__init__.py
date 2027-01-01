# ruff: noqa: N999 -- the directory name IS the pack id (bead-space); it loads by file path
"""bead-space tool pack -- an agent reads the work universe and manages its OWN beads.

Five tools over the platform's BeadSpace API (``/api/beadspace/*`` on
api.aitherium.com, Genesis ``routers/beadspace.py``):

    bead_graph   read the universe (public view; ``view="operator"`` needs an operator)
    bead_list    the beads you own
    bead_add     create a bead -- owned by YOU, whoever you claim to be
    bead_update  change one of your beads
    bead_link    link one of your beads to anyone's (delegation / A2A)

SCOPING LIVES ON THE SERVER. This module never sends an owner it was not given and
never asserts who the caller is: Genesis takes the actor from the verified bearer
and refuses (403) an edit to someone else's bead. A client-side check here would
only be a second opinion that a modified client skips.

Configuration: ``AITHER_BEADSPACE_URL`` (default ``https://api.aitherium.com``),
``AITHER_BEADSPACE_WEB_URL`` (default ``https://app.aitherium.com/?app=bead-space``);
the bearer comes from adk's own credential resolution (``adk login``).
"""

from __future__ import annotations

import json as _json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Optional

logger = logging.getLogger("awpack.bead_space")

DEFAULT_BASE_URL = "https://api.aitherium.com"
DEFAULT_WEB_URL = "https://app.aitherium.com/?app=bead-space"
MOBILE_DEEP_LINK = "aither://beadspace"
DESKTOP_EXTENSION = "bead-space"
TIMEOUT_S = 15.0

VALID_STATUSES = ("open", "in_progress", "blocked", "deferred", "done")
VALID_VISIBILITIES = ("internal", "public")
VALID_LINK_KINDS = ("related", "blocks", "parent-child")


def _base_url() -> str:
    return (os.environ.get("AITHER_BEADSPACE_URL") or DEFAULT_BASE_URL).rstrip("/")


def _web_url(agent: str = "") -> str:
    base = (os.environ.get("AITHER_BEADSPACE_WEB_URL") or DEFAULT_WEB_URL).strip()
    clean_agent = agent.strip().lower()
    if not clean_agent:
        return base
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}agent={urllib.parse.quote(clean_agent, safe='')}"


def _mobile_deep_link(agent: str = "") -> str:
    clean_agent = agent.strip().lower()
    if not clean_agent:
        return MOBILE_DEEP_LINK
    return f"{MOBILE_DEEP_LINK}?agent={urllib.parse.quote(clean_agent, safe='')}"


def _surface_meta(agent: str = "") -> Dict[str, str]:
    return {
        "beadspace_url": _base_url(),
        "web_url": _web_url(agent),
        "mobile_deep_link": _mobile_deep_link(agent),
        "desktop_extension": DESKTOP_EXTENSION,
    }


def _bearer() -> str:
    """The signed-in agent's bearer, from adk's credential store. '' when absent."""
    try:
        from adk.auth import resolve_credentials
    except ImportError:
        return ""
    try:
        return (resolve_credentials().access_token or "").strip()
    except Exception:  # noqa: BLE001 - no credentials is a state, reported per call
        return ""


class _UrllibResponse:
    """Minimal httpx-compatible response shim when httpx is not installed."""

    def __init__(self, status_code: int, text: str) -> None:
        self.status_code = status_code
        self.text = text

    def json(self) -> Any:
        return _json.loads(self.text)


class _UrllibClient:
    """Stdlib urllib fallback matching httpx.Client's context-manager interface."""

    def __init__(self, timeout: float = TIMEOUT_S) -> None:
        self._timeout = timeout

    def __enter__(self) -> "_UrllibClient":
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
    ) -> _UrllibResponse:
        full_url = url
        if params:
            qs = urllib.parse.urlencode(params)
            sep = "&" if "?" in full_url else "?"
            full_url = f"{full_url}{sep}{qs}"
        req_headers = dict(headers or {})
        data: Optional[bytes] = None
        if json is not None:
            data = _json.dumps(json).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(
            full_url,
            data=data,
            method=method.upper(),
            headers=req_headers,
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                body_str = resp.read().decode("utf-8", errors="replace")
                return _UrllibResponse(int(resp.status), body_str)
        except urllib.error.HTTPError as exc:
            try:
                body_text = exc.read().decode("utf-8", errors="replace")
            except OSError:
                body_text = str(exc)
            return _UrllibResponse(int(exc.code), body_text)


def _default_client() -> Any:
    """Return an httpx.Client when installed, else a zero-dep stdlib urllib client."""
    try:
        import httpx

        return httpx.Client(timeout=TIMEOUT_S)
    except ImportError:
        return _UrllibClient(timeout=TIMEOUT_S)


#: Seam for tests: returns an object with ``request(method, url, **kw)``.
_client_factory: Callable[[], Any] = _default_client


def _call(
    method: str,
    path: str,
    *,
    auth: bool,
    params: Optional[Dict[str, Any]] = None,
    json: Optional[Dict[str, Any]] = None,
    agent: str = "",
) -> Dict[str, Any]:
    meta = _surface_meta(agent)
    headers = {"Accept": "application/json", "User-Agent": "awpack-bead-space/0.2"}
    if auth:
        token = _bearer()
        if not token:
            return {
                "ok": False,
                "status": 401,
                "error": "not signed in: run `adk login` so beads are written as you",
                **meta,
            }
        headers["Authorization"] = f"Bearer {token}"
    url = f"{_base_url()}/api/beadspace/{path}"
    try:
        with _client_factory() as client:
            resp = client.request(method, url, headers=headers, params=params, json=json)
    except Exception as exc:  # noqa: BLE001 - surface transport failure to the agent
        return {"ok": False, "status": 0, "error": f"{type(exc).__name__}: {exc}", **meta}
    try:
        body = resp.json()
    except ValueError:
        body = {"detail": resp.text[:300]}
    if resp.status_code >= 400:
        detail = body.get("detail") if isinstance(body, dict) else body
        return {"ok": False, "status": resp.status_code, "error": str(detail or body), **meta}
    return {"ok": True, "status": resp.status_code, "data": body, **meta}


def bead_graph(agent: str = "", view: str = "public", max_nodes: int = 160) -> Dict[str, Any]:
    """Read the BeadSpace work universe: every agent's constellation of beads (Atlas PM items,
    tasks, salon threads, agent-written beads) with links. Pass agent to scope to one agent."""
    try:
        bounded_nodes = max(1, min(int(max_nodes), 400))
    except (TypeError, ValueError):
        bounded_nodes = 160
    params: Dict[str, Any] = {
        "view": "operator" if view == "operator" else "public",
        "max_nodes": bounded_nodes,
    }
    clean_agent = str(agent or "").strip().lower()
    if clean_agent:
        params["agent"] = clean_agent
    return _call(
        "GET", "graph", auth=params["view"] == "operator", params=params, agent=clean_agent
    )


def bead_list() -> Dict[str, Any]:
    """List the beads you own in the BeadSpace work universe."""
    return _call("GET", "beads", auth=True)


def bead_add(
    title: str,
    status: str = "open",
    visibility: str = "internal",
    parent_id: str = "",
) -> Dict[str, Any]:
    """Add a bead (a unit of your work) to the BeadSpace universe. It is owned by you.
    status: open|in_progress|blocked|deferred|done. visibility: internal|public (public
    beads show their title on your public Space page)."""
    clean_title = str(title or "").strip()
    if not clean_title:
        return {"ok": False, "status": 422, "error": "title is required", **_surface_meta()}
    clean_status = str(status or "open").strip().lower()
    if clean_status not in VALID_STATUSES:
        return {
            "ok": False,
            "status": 422,
            "error": f"status must be one of: {', '.join(VALID_STATUSES)}",
            **_surface_meta(),
        }
    clean_visibility = str(visibility or "internal").strip().lower()
    if clean_visibility not in VALID_VISIBILITIES:
        return {
            "ok": False,
            "status": 422,
            "error": f"visibility must be one of: {', '.join(VALID_VISIBILITIES)}",
            **_surface_meta(),
        }
    body: Dict[str, Any] = {
        "title": clean_title,
        "status": clean_status,
        "visibility": clean_visibility,
    }
    clean_parent = str(parent_id or "").strip()
    if clean_parent:
        body["parent_id"] = clean_parent
    return _call("POST", "beads", auth=True, json=body)


def bead_update(
    bead_id: str,
    title: str = "",
    status: str = "",
    visibility: str = "",
) -> Dict[str, Any]:
    """Update one of YOUR beads (title, status, visibility). Another agent's bead is refused."""
    clean_id = str(bead_id or "").strip()
    if not clean_id:
        return {"ok": False, "status": 422, "error": "bead_id is required", **_surface_meta()}
    body: Dict[str, str] = {}
    if title and str(title).strip():
        body["title"] = str(title).strip()
    if status and str(status).strip():
        clean_status = str(status).strip().lower()
        if clean_status not in VALID_STATUSES:
            return {
                "ok": False,
                "status": 422,
                "error": f"status must be one of: {', '.join(VALID_STATUSES)}",
                **_surface_meta(),
            }
        body["status"] = clean_status
    if visibility and str(visibility).strip():
        clean_visibility = str(visibility).strip().lower()
        if clean_visibility not in VALID_VISIBILITIES:
            return {
                "ok": False,
                "status": 422,
                "error": f"visibility must be one of: {', '.join(VALID_VISIBILITIES)}",
                **_surface_meta(),
            }
        body["visibility"] = clean_visibility
    if not body:
        return {"ok": False, "status": 422, "error": "nothing to update", **_surface_meta()}
    safe_id = urllib.parse.quote(clean_id, safe="")
    return _call("PATCH", f"beads/{safe_id}", auth=True, json=body)


def bead_link(source: str, target: str, kind: str = "related") -> Dict[str, Any]:
    """Link one of YOUR beads (source) to any bead (target): kind related|blocks|parent-child.
    Linking to another agent's bead is how delegation and A2A show in the universe."""
    clean_source = str(source or "").strip()
    clean_target = str(target or "").strip()
    if not clean_source or not clean_target:
        return {
            "ok": False,
            "status": 422,
            "error": "source and target bead ids are required",
            **_surface_meta(),
        }
    clean_kind = str(kind or "related").strip().lower()
    if clean_kind not in VALID_LINK_KINDS:
        return {
            "ok": False,
            "status": 422,
            "error": f"kind must be one of: {', '.join(VALID_LINK_KINDS)}",
            **_surface_meta(),
        }
    return _call(
        "POST",
        "links",
        auth=True,
        json={"source": clean_source, "target": clean_target, "kind": clean_kind},
    )


TOOLS = (bead_graph, bead_list, bead_add, bead_update, bead_link)
_ACTION_CLASS = {"bead_graph": "read", "bead_list": "read"}


def register(registry: Any) -> int:
    """Register the five bead tools on an adk ToolRegistry. Returns the count."""
    count = 0
    for fn in TOOLS:
        try:
            action_class = _ACTION_CLASS.get(fn.__name__, "write")
            if hasattr(registry, "register"):
                try:
                    registry.register(
                        fn,
                        name=fn.__name__,
                        description=(fn.__doc__ or "").strip(),
                        action_class=action_class,
                    )
                except TypeError:
                    registry.register(fn)
            elif hasattr(registry, "register_function"):
                registry.register_function(fn)
            elif callable(registry):
                registry(fn)
            else:
                continue
            count += 1
        except Exception as exc:  # noqa: BLE001 - a registry refusal must not kill agent boot
            logger.warning("bead-space: could not register %s (%s)", fn.__name__, exc)
    return count
