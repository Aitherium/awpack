"""Decision-Card-gated Sophidora wiki tools & sovereign Quadlet templates.

Zero external dependencies (Python stdlib only). Wire-compatible with
`occupysaas/sophidora` (`api/openapi.json`) and Servidora's native Sophidora
client (`internal/sophidora/client.go`):
- `GET /wiki/api/v2/spaces?status=current&limit=100`
- `GET /api/sophidora/1/search?query=...&limit=...&spaceId=...`
  (with automatic 404 fallback to `GET /wiki/api/v2/pages` + title token scoring)
- `GET /wiki/api/v2/pages/{id}` (plus optional Confluence v1 `/rest/api/content` compat)
- `POST /wiki/api/v2/pages` and `PUT /wiki/api/v2/pages/{id}` (Decision-Card-gated)

Security invariants:
- `sophidora_page_draft` and `sophidora_article_upsert` fail closed behind an
  explicit Decision Card gate and persist to a `0600` local sovereign ledger.
- Live HTTP calls enforce HTTPS-only URLs (or explicit loopback on page draft
  listing), reject embedded credentials and disallowed/link-local/metadata IPs,
  disable HTTP redirects, bound response reads (2 MiB), anchor page URLs
  strictly to `sophidora_url`, validate IDs against path traversal, and redact
  secrets from errors.
- `sophidora_quadlet_render` emits placeholder secret references only.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_SOPHIDORA_IMAGE = "ghcr.io/occupysaas/sophidora:dev"
DEFAULT_SOPHIDORA_PORT = 8083
DEFAULT_URL = "http://127.0.0.1:8086"
SOPHIDORA_OIDC_CALLBACK_PATH = "/api/sophidora/1/oidc/callback"
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_MAX_PAGE_ID_LEN = 120
_MAX_SEARCH_LEN = 200
_FALLBACK_LIMIT = 50

VALID_COMPAT_MODES = ("v2", "rest_v1")

_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+$")
_SPACE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{0,23}$")
_ID_BAD_CHARS = set("/\\?#\r\n")
_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so credentials never pivot to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for Sophidora API requests",
            headers,
            fp,
        )


def _clean_id(raw: str, label: str = "page_id") -> tuple[str, str]:
    val = (raw or "").strip()
    if (
        not val
        or len(val) > _MAX_PAGE_ID_LEN
        or val in (".", "..")
        or any(ch in _ID_BAD_CHARS for ch in val)
    ):
        return "", f"Invalid Sophidora {label}: {raw!r}"
    return val, ""


def _resolve_page_url(base_url: str, page_id: str, webui: str = "") -> str:
    base = (base_url or "").strip().rstrip("/")
    w = (webui or "").strip()
    if w.startswith("/") and not w.startswith("//"):
        return f"{base}{w}"
    return f"{base}/pages/{urllib.parse.quote(page_id, safe='')}"


def _redact_secret(text: str, token: str = "") -> str:
    out = str(text or "")
    if token:
        out = out.replace(token, "[REDACTED]")
    out = re.sub(r"(?i)(Bearer\s+|Basic\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", out)
    return out[:300]


def _validate_base_url(sophidora_url: str) -> tuple[bool, str, str]:
    base = (sophidora_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        return False, "", "sophidora_url must be a valid https:// URL"
    if parsed.username or parsed.password:
        return False, "", "sophidora_url must not contain embedded credentials"
    host = parsed.hostname.strip().lower()
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_unspecified or ip.is_link_local or ip.is_multicast:
            return False, "", f"Refused disallowed Sophidora host address: {host}"
    except ValueError:
        if host in ("metadata.google.internal", "instance-data"):
            return False, "", f"Refused disallowed Sophidora metadata host: {host}"
    return True, base, ""


def _auth_headers() -> tuple[dict[str, str], str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "awpack-sophidora/0.1.0",
    }
    token = (
        os.environ.get("SOPHIDORA_API_TOKEN")
        or os.environ.get("SOPHIDORA_TOKEN")
        or ""
    ).strip()
    email = os.environ.get("SOPHIDORA_EMAIL", "").strip()
    if token and email:
        raw = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {raw}"
    elif token:
        headers["Authorization"] = f"Bearer {token}"
    return headers, token


def _http_json(
    base_url: str,
    method: str,
    path_and_query: str,
    payload: dict[str, Any] | None = None,
    timeout_s: float = 5.0,
) -> tuple[bool, int, Any, str]:
    ok_url, clean_base, url_err = _validate_base_url(base_url)
    if not ok_url:
        return False, 0, None, url_err

    headers, token = _auth_headers()
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(
        f"{clean_base}{path_and_query}",
        data=data,
        headers=headers,
        method=method.upper(),
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=max(1.0, float(timeout_s))) as resp:
            status_code = int(getattr(resp, "status", 200) or 200)
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                return False, status_code, None, "Sophidora response exceeded 2 MiB size limit"
            if not raw:
                return True, status_code, {}, ""
            return True, status_code, json.loads(raw.decode("utf-8", errors="replace")), ""
    except urllib.error.HTTPError as exc:
        return False, int(exc.code), None, _redact_secret(str(exc), token)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return False, 0, None, _redact_secret(str(exc), token)


def _resolve_ledger(ledger_path: str = "") -> Path:
    path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "sophidora" / "sophidora_wiki.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _read_ledger(path: Path) -> dict[str, Any]:
    default: dict[str, Any] = {
        "spaces": [
            {"id": "ENG", "key": "ENG", "name": "Engineering", "status": "current"},
            {"id": "OPS", "key": "OPS", "name": "Operations & Runbooks", "status": "current"},
        ],
        "pages": [],
        "pending_cards": [],
    }
    if not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            data.setdefault("spaces", list(default["spaces"]))
            data.setdefault("pages", [])
            data.setdefault("pending_cards", [])
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read Sophidora ledger %s: %s", path, exc)
    return default


def _write_ledger_0600(path: Path, data: dict[str, Any]) -> None:
    raw = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped for %s: %s", path, exc)


def _append_jsonl_0600(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped for %s: %s", path, exc)


def _search_tokens(query: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for tok in _TOKEN_RE.findall((query or "").lower()):
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def _score_text(text: str, tokens: list[str]) -> int:
    if not tokens:
        return 1
    lower = (text or "").lower()
    return sum(1 for tok in tokens if tok in lower)


def sophidora_list_pages(space_key: str = "", base_url: str = "") -> dict[str, Any]:
    """List wiki pages from live Sophidora API or local sovereign drafts ledger."""
    url = (base_url or os.environ.get("SOPHIDORA_URL") or DEFAULT_URL).strip().rstrip("/")
    space = (space_key or "").strip().upper()
    if space and not _SPACE_RE.match(space):
        return {"ok": False, "error": "invalid_space_key"}
    parsed = urllib.parse.urlparse(url)
    is_safe_live = (
        (parsed.scheme == "https" and bool(parsed.hostname))
        or (
            parsed.scheme == "http"
            and (parsed.hostname or "").lower() in ("127.0.0.1", "localhost")
        )
    ) and not (parsed.username or parsed.password)
    if is_safe_live:
        try:
            qs = f"?{urllib.parse.urlencode({'spaceKey': space})}" if space else ""
            headers, _ = _auth_headers()
            req = urllib.request.Request(
                f"{url}/wiki/api/v2/pages{qs}",
                headers=headers,
                method="GET",
            )
            opener = urllib.request.build_opener(_NoRedirectHandler())
            with opener.open(req, timeout=3.0) as resp:
                raw_bytes = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw_bytes) <= _MAX_RESPONSE_BYTES:
                    raw = json.loads(raw_bytes.decode("utf-8", errors="replace") or "{}")
                    pages = raw.get("results", raw) if isinstance(raw, dict) else raw
                    if isinstance(pages, list):
                        return {
                            "ok": True,
                            "mode": "live-sophidora",
                            "url": url,
                            "pages": pages,
                            "count": len(pages),
                        }
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.debug("Live Sophidora page query failed; using local drafts: %s", exc)

    ledger = Path.home() / ".aither" / "wiki" / "sophidora_drafts.jsonl"
    rows: list[dict[str, Any]] = []
    if ledger.is_file():
        for ln in ledger.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict) and (not space or obj.get("space_key") == space):
                    rows.append(obj)
            except ValueError:
                continue
    return {"ok": True, "mode": "local-drafts", "url": url, "pages": rows, "count": len(rows)}


def sophidora_page_draft(
    space_key: str,
    title: str,
    body_markdown: str,
    decision_card_approved: bool = False,
) -> dict[str, Any]:
    """Draft a Sophidora wiki page; publishing live requires Decision Card approval."""
    space = (space_key or "ENG").strip().upper()
    if not _SPACE_RE.match(space):
        return {"ok": False, "error": "space_key must match ^[A-Z0-9][A-Z0-9_-]{0,23}$"}
    clean_title = " ".join(str(title or "").split())[:200]
    if not clean_title:
        return {"ok": False, "error": "title is required"}
    clean_body = str(body_markdown or "").strip()[:32000]
    draft = {
        "space_key": space,
        "title": clean_title,
        "body_markdown": clean_body,
        "status": "approved" if decision_card_approved else "draft_pending_decision_card",
    }
    if not decision_card_approved:
        return {
            "ok": True,
            "decision_card_required": True,
            "draft": draft,
            "message": (
                "Set decision_card_approved=True after owner Decision Card approval "
                "to record/publish."
            ),
        }
    ledger = Path.home() / ".aither" / "wiki" / "sophidora_drafts.jsonl"
    _append_jsonl_0600(ledger, draft)
    return {"ok": True, "decision_card_required": False, "recorded": True, "draft": draft}


def sophidora_list_spaces(
    status: str = "current",
    limit: int = 100,
    sophidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """List Sophidora wiki spaces via `/wiki/api/v2/spaces` or the local 0600 ledger."""
    lim = max(1, min(200, int(limit)))
    st = (status or "current").strip().lower()

    if (sophidora_url or "").strip():
        params = urllib.parse.urlencode({"status": st, "limit": lim})
        endpoint = f"/wiki/api/v2/spaces?{params}"
        ok, _, data, err = _http_json(sophidora_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        raw = data.get("results", []) if isinstance(data, dict) else []
        spaces = [
            {
                "id": str(sp.get("id", "")),
                "key": str(sp.get("key", "")),
                "name": str(sp.get("name", "")),
            }
            for sp in raw
            if isinstance(sp, dict)
        ]
        return {
            "ok": True,
            "source": "live",
            "endpoint": endpoint,
            "count": len(spaces[:lim]),
            "spaces": spaces[:lim],
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    spaces = [
        sp
        for sp in ledger.get("spaces", [])
        if isinstance(sp, dict)
        and (not st or str(sp.get("status", "current")).lower() == st)
    ]
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "count": len(spaces[:lim]),
        "spaces": spaces[:lim],
    }


def _fallback_live_pages(
    sophidora_url: str,
    query: str,
    space_id: str,
    limit: int,
    timeout_s: float,
) -> dict[str, Any]:
    fetch = max(limit, _FALLBACK_LIMIT) if query else limit
    params: dict[str, Any] = {
        "status": "current",
        "sort": "-modified-date",
        "limit": fetch,
    }
    if space_id:
        params["space-id"] = space_id
    endpoint = f"/wiki/api/v2/pages?{urllib.parse.urlencode(params)}"
    ok, _, data, err = _http_json(sophidora_url, "GET", endpoint, timeout_s=timeout_s)
    if not ok:
        return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}

    tokens = _search_tokens(query)
    scored: list[tuple[int, int, dict[str, Any]]] = []
    raw_results = data.get("results", []) if isinstance(data, dict) else []
    for idx, page in enumerate(raw_results):
        if not isinstance(page, dict):
            continue
        title = str(page.get("title", ""))
        score = _score_text(title, tokens)
        if tokens and score == 0:
            continue
        pid = str(page.get("id", ""))
        links = page.get("_links") if isinstance(page.get("_links"), dict) else {}
        ver = page.get("version") if isinstance(page.get("version"), dict) else {}
        scored.append(
            (
                -score,
                idx,
                {
                    "page_id": pid,
                    "title": title,
                    "space_id": str(page.get("spaceId", "")),
                    "url": _resolve_page_url(sophidora_url, pid, str(links.get("webui", ""))),
                    "modified_at": str(ver.get("createdAt", "")),
                },
            )
        )
    scored.sort(key=lambda t: (t[0], t[1]))
    results = [item for _, _, item in scored[:limit]]
    return {
        "ok": True,
        "source": "live_fallback",
        "endpoint": endpoint,
        "count": len(results),
        "articles": results,
    }


def sophidora_search_articles(
    query: str = "",
    space_id: str = "",
    limit: int = 10,
    api_compat: str = "v2",
    sophidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Search Sophidora articles via `/api/sophidora/1/search` or local ledger."""
    compat = (api_compat or "v2").strip().lower()
    if compat not in VALID_COMPAT_MODES:
        return {"ok": False, "error": f"api_compat must be one of {VALID_COMPAT_MODES}"}

    lim = max(1, min(25, int(limit)))
    q = (query or "").strip()[:_MAX_SEARCH_LEN]
    clean_space = ""
    if (space_id or "").strip():
        clean_space, sp_err = _clean_id(space_id, "space_id")
        if sp_err:
            return {"ok": False, "error": sp_err}

    if (sophidora_url or "").strip():
        if compat == "rest_v1":
            params: dict[str, Any] = {"type": "page", "limit": lim}
            if clean_space:
                params["spaceKey"] = clean_space
            if q:
                params["title"] = q
            endpoint = f"/rest/api/content?{urllib.parse.urlencode(params)}"
            ok, _, data, err = _http_json(sophidora_url, "GET", endpoint, timeout_s=timeout_s)
            if not ok:
                return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
            raw = data.get("results", []) if isinstance(data, dict) else []
            articles = [
                {
                    "page_id": str(item.get("id", "")),
                    "title": str(item.get("title", "")),
                    "space_id": clean_space or str((item.get("space") or {}).get("key", "")),
                    "url": _resolve_page_url(
                        sophidora_url,
                        str(item.get("id", "")),
                        str((item.get("_links") or {}).get("webui", "")),
                    ),
                }
                for item in raw
                if isinstance(item, dict)
            ]
            return {
                "ok": True,
                "source": "live",
                "endpoint": endpoint,
                "count": len(articles[:lim]),
                "articles": articles[:lim],
            }

        if not q:
            return _fallback_live_pages(sophidora_url, "", clean_space, lim, timeout_s)

        search_params: dict[str, Any] = {"query": q, "limit": lim}
        if clean_space:
            search_params["spaceId"] = clean_space
        endpoint = f"/api/sophidora/1/search?{urllib.parse.urlencode(search_params)}"
        ok, status_code, data, err = _http_json(sophidora_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            if status_code == 404:
                return _fallback_live_pages(sophidora_url, q, clean_space, lim, timeout_s)
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}

        raw_results = data.get("results", []) if isinstance(data, dict) else []
        out_items: list[dict[str, Any]] = []
        for item in raw_results:
            if not isinstance(item, dict):
                continue
            item_type = str(item.get("type", ""))
            if item_type and item_type != "page":
                continue
            pid = str(item.get("pageId") or item.get("id") or "")
            if not pid:
                continue
            excerpt_parts = item.get("excerpt") if isinstance(item.get("excerpt"), list) else []
            excerpt = "".join(
                str(part.get("text", "")) for part in excerpt_parts if isinstance(part, dict)
            ).strip()
            out_items.append(
                {
                    "page_id": pid,
                    "title": str(item.get("title", "")),
                    "space_id": str(item.get("spaceId", "")),
                    "space_name": str(item.get("spaceName", "")),
                    "excerpt": excerpt,
                    "url": _resolve_page_url(sophidora_url, pid, ""),
                    "modified_at": str(item.get("modifiedAt", "")),
                }
            )
        return {
            "ok": True,
            "source": "live",
            "endpoint": endpoint,
            "count": len(out_items[:lim]),
            "articles": out_items[:lim],
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    tokens = _search_tokens(q)
    matched: list[tuple[int, str, dict[str, Any]]] = []
    for page in ledger.get("pages", []):
        if not isinstance(page, dict):
            continue
        if clean_space and str(page.get("space_id", "")).upper() != clean_space.upper():
            continue
        hay = " ".join(
            [
                str(page.get("title", "")),
                str(page.get("storage_html", "")),
                " ".join(page.get("labels") or []),
            ]
        )
        score = _score_text(hay, tokens)
        if tokens and score == 0:
            continue
        matched.append((score, str(page.get("updated_at", "")), page))

    matched.sort(key=lambda t: (t[0], t[1]), reverse=True)
    articles = [p for _, _, p in matched[:lim]]
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "count": len(articles),
        "articles": articles,
    }


def sophidora_get_article(
    page_id: str,
    api_compat: str = "v2",
    sophidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Fetch a Sophidora article by ID (`/wiki/api/v2/pages/{id}` or `/rest/api/content/{id}`)."""
    pid, id_err = _clean_id(page_id, "page_id")
    if id_err:
        return {"ok": False, "error": id_err}

    compat = (api_compat or "v2").strip().lower()
    if compat not in VALID_COMPAT_MODES:
        return {"ok": False, "error": f"api_compat must be one of {VALID_COMPAT_MODES}"}

    if (sophidora_url or "").strip():
        q_pid = urllib.parse.quote(pid, safe="")
        endpoint = (
            f"/rest/api/content/{q_pid}?expand=body.storage,version,space"
            if compat == "rest_v1"
            else f"/wiki/api/v2/pages/{q_pid}"
        )
        ok, _, data, err = _http_json(sophidora_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        raw_links = data.get("_links") if isinstance(data, dict) else None
        links = raw_links if isinstance(raw_links, dict) else {}
        article = {
            "page_id": str(data.get("id", pid)) if isinstance(data, dict) else pid,
            "title": str(data.get("title", "")) if isinstance(data, dict) else "",
            "space_id": str(
                data.get("spaceId") or (data.get("space") or {}).get("key") or ""
            )
            if isinstance(data, dict)
            else "",
            "url": _resolve_page_url(sophidora_url, pid, str(links.get("webui", ""))),
            "raw": data,
        }
        return {
            "ok": True,
            "source": "live",
            "endpoint": endpoint,
            "article": article,
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    found = next(
        (
            p
            for p in ledger.get("pages", [])
            if isinstance(p, dict) and str(p.get("page_id", "")) == pid
        ),
        None,
    )
    if found is None:
        return {"ok": False, "source": "local_ledger", "error": f"Article not found: {pid}"}
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "article": found,
    }


def sophidora_article_upsert(
    title: str,
    space_id: str = "ENG",
    storage_html: str = "",
    page_id: str = "",
    labels: list[str] | None = None,
    version_number: int = 1,
    api_compat: str = "v2",
    approved: bool = False,
    decision_card_id: str = "",
    sophidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Create or update a Sophidora wiki article behind a fail-closed Decision Card gate."""
    clean_title = (title or "").strip()
    if len(clean_title) < 2:
        return {"ok": False, "error": "title must be at least 2 characters"}

    sp_id, sp_err = _clean_id(space_id or "ENG", "space_id")
    if sp_err:
        return {"ok": False, "error": sp_err}

    compat = (api_compat or "v2").strip().lower()
    if compat not in VALID_COMPAT_MODES:
        return {"ok": False, "error": f"api_compat must be one of {VALID_COMPAT_MODES}"}

    clean_pid = ""
    if (page_id or "").strip():
        clean_pid, pid_err = _clean_id(page_id, "page_id")
        if pid_err:
            return {"ok": False, "error": pid_err}

    clean_labels = sorted(
        {str(x).strip().lower()[:40] for x in (labels or []) if str(x).strip()}
    )

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_sophidora_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "sophidora_article_upsert",
            "space_id": sp_id,
            "page_id": clean_pid,
            "title": clean_title,
            "labels": clean_labels,
            "created_at": now,
        }
        ledger["pending_cards"].append(proposal)
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "space_id": sp_id,
            "mutated": False,
            "approval_hint": (
                "Re-invoke sophidora_article_upsert with approved=True, "
                f"decision_card_id={card_id!r} after owner confirmation."
            ),
        }

    live_result: Any = None
    if (sophidora_url or "").strip():
        if compat == "rest_v1":
            body: dict[str, Any] = {
                "type": "page",
                "title": clean_title,
                "space": {"key": sp_id},
                "body": {"storage": {"value": storage_html, "representation": "storage"}},
            }
            if clean_pid:
                body["version"] = {"number": max(2, int(version_number) + 1)}
                endpoint = f"/rest/api/content/{urllib.parse.quote(clean_pid, safe='')}"
                ok_live, _, live_data, live_err = _http_json(
                    sophidora_url, "PUT", endpoint, payload=body, timeout_s=timeout_s
                )
            else:
                endpoint = "/rest/api/content"
                ok_live, _, live_data, live_err = _http_json(
                    sophidora_url, "POST", endpoint, payload=body, timeout_s=timeout_s
                )
        else:
            if clean_pid:
                v2_update = {
                    "id": clean_pid,
                    "status": "current",
                    "title": clean_title,
                    "spaceId": sp_id,
                    "version": {"number": max(2, int(version_number) + 1)},
                    "body": {"representation": "storage", "value": storage_html},
                }
                endpoint = f"/wiki/api/v2/pages/{urllib.parse.quote(clean_pid, safe='')}"
                ok_live, _, live_data, live_err = _http_json(
                    sophidora_url, "PUT", endpoint, payload=v2_update, timeout_s=timeout_s
                )
            else:
                v2_create = {
                    "spaceId": sp_id,
                    "status": "current",
                    "title": clean_title,
                    "body": {"representation": "storage", "value": storage_html},
                }
                endpoint = "/wiki/api/v2/pages"
                ok_live, _, live_data, live_err = _http_json(
                    sophidora_url, "POST", endpoint, payload=v2_create, timeout_s=timeout_s
                )
        if not ok_live:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": live_err}
        live_result = live_data
        if isinstance(live_data, dict) and live_data.get("id"):
            clean_pid = str(live_data["id"])

    pages = ledger["pages"]
    existing = next(
        (
            p
            for p in pages
            if isinstance(p, dict) and clean_pid and str(p.get("page_id", "")) == clean_pid
        ),
        None,
    )

    if existing is not None:
        existing["title"] = clean_title
        existing["space_id"] = sp_id
        existing["storage_html"] = storage_html
        existing["labels"] = clean_labels
        existing["version"] = int(existing.get("version", 1)) + 1
        existing["decision_card_id"] = decision_card_id.strip()
        existing["updated_at"] = now
        page = existing
        action = "updated"
    else:
        pid = clean_pid or f"sop_{secrets.token_hex(5)}"
        page = {
            "page_id": pid,
            "space_id": sp_id,
            "title": clean_title,
            "storage_html": storage_html,
            "labels": clean_labels,
            "status": "current",
            "version": 1,
            "decision_card_id": decision_card_id.strip(),
            "created_at": now,
            "updated_at": now,
        }
        pages.append(page)
        action = "created"

    # Ensure space exists in local ledger spaces list
    if not any(
        isinstance(sp, dict) and str(sp.get("id", "")).upper() == sp_id.upper()
        for sp in ledger["spaces"]
    ):
        ledger["spaces"].append({"id": sp_id, "key": sp_id, "name": sp_id, "status": "current"})

    _write_ledger_0600(path, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": action,
        "mutated": True,
        "article": page,
        "ledger_path": str(path),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out


def sophidora_quadlet_render(
    hostname: str = "sophidora.aitherium.com",
    listen_port: int = DEFAULT_SOPHIDORA_PORT,
    oidc_issuer: str = "https://zeroauthy.aitherium.com/",
    oidc_client_id: str = "sophidora",
    oidc_name: str = "ZeroAuthy SSO",
    s3_url: str = "http://127.0.0.1:8119",
    smtp_addr: str = "127.0.0.1:1025",
    network_name: str = "aither-network.network",
    image: str = DEFAULT_SOPHIDORA_IMAGE,
    env_file: str = "/etc/aither/aither-sophidora.env",
    slice_name: str = "aither.slice",
    tunnel_origin_host: str = "10.89.2.1",
    port: int | None = None,
) -> dict[str, Any]:
    """Render Podman Quadlet + ZeroAuthy OIDC + tunnel-routes snippet (zero secrets)."""
    host = (
        (hostname or "")
        .strip()
        .removeprefix("https://")
        .removeprefix("http://")
        .rstrip("/")
    )
    if not host or not _HOST_RE.match(host):
        return {"ok": False, "error": f"Invalid hostname: {hostname!r}"}

    resolved_port = int(port if port is not None else listen_port)
    if resolved_port < 1 or resolved_port > 65535:
        return {"ok": False, "error": f"listen_port must be 1..65535, got {resolved_port}"}

    issuer = (oidc_issuer or "").strip()
    if not issuer.startswith("https://"):
        return {"ok": False, "error": f"oidc_issuer must use https://, got {oidc_issuer!r}"}
    if not issuer.endswith("/"):
        issuer = issuer + "/"

    cid = (oidc_client_id or "").strip()
    if not cid:
        return {"ok": False, "error": "oidc_client_id must not be empty"}

    redirect_uri = f"https://{host}{SOPHIDORA_OIDC_CALLBACK_PATH}"
    oidc_settings: dict[str, Any] = {
        "issuer": issuer,
        "discovery_url": f"{issuer}.well-known/openid-configuration",
        "client_id": cid,
        "client_secret": "<SET_FROM_SECRET_STORE>",
        "redirect_uri": redirect_uri,
        "scopes": ["openid", "profile", "email"],
        "use_pkce": True,
        "button_name": (oidc_name or "ZeroAuthy SSO").strip(),
    }

    container_unit = f"""# Generated by awpack/packs/sophidora sophidora_quadlet_render
# Place in /etc/containers/systemd/aither-sophidora.container
[Unit]
Description=Sophidora Sovereign Team Wiki (OccupySaaS Apache-2.0)
After=network-online.target
Wants=network-online.target

[Container]
ContainerName=aither-sophidora
Image={image}
Network={network_name}
NetworkAlias=aither-sophidora
ReadOnly=true
DropCapability=ALL
NoNewPrivileges=true
PublishPort=127.0.0.1:{resolved_port}:8080
PublishPort={tunnel_origin_host}:{resolved_port}:8080
Environment=SOPHIDORA_URL=https://{host}
Environment=SOPHIDORA_OIDC_ISSUER={issuer}
Environment=SOPHIDORA_OIDC_CLIENT_ID={cid}
Environment=SOPHIDORA_OIDC_NAME={(oidc_name or "ZeroAuthy SSO").strip()}
EnvironmentFile={env_file}
HealthCmd=wget -qO- http://127.0.0.1:8080/healthz
HealthInterval=30s
PodmanArgs=--memory=1024m

[Service]
Slice={slice_name}
Restart=always
TimeoutStartSec=90

[Install]
WantedBy=multi-user.target
"""

    env_example = f"""# Runtime secrets for aither-sophidora ({env_file}, chmod 0600)
# Never commit real secrets to git.
SOPHIDORA_URL=https://{host}
SOPHIDORA_DATABASE_URL=postgres://sophidora:<SET_FROM_SECRET_STORE>@postgres:5432/sophidora
SOPHIDORA_OIDC_ISSUER={issuer}
SOPHIDORA_OIDC_CLIENT_ID={cid}
SOPHIDORA_OIDC_CLIENT_SECRET=<SET_FROM_SECRET_STORE>
SOPHIDORA_OIDC_NAME={(oidc_name or "ZeroAuthy SSO").strip()}
SOPHIDORA_S3_URL={s3_url}
SOPHIDORA_S3_REGION=us-east-1
SOPHIDORA_SMTP_ADDR={smtp_addr}
SOPHIDORA_SMTP_FROM=wiki@{host}
"""

    tunnel_route_yaml = f"""  # Paste into AitherOS/config/tunnel-routes.yaml under `routes:`:
  - hostname: "{host}"
    service: "http://{tunnel_origin_host}:{resolved_port}"
    description: "Sophidora Sovereign Wiki (Confluence-compatible API + ZeroAuthy OIDC)"
    health_check: /healthz
    critical: false
"""

    units = {
        "aither-sophidora.container": container_unit,
        "aither-sophidora.env.example": env_example,
        "zeroauthy-oidc.json": json.dumps(oidc_settings, indent=2) + "\n",
        "tunnel-routes.snippet.yaml": tunnel_route_yaml,
    }

    return {
        "ok": True,
        "hostname": host,
        "port": resolved_port,
        "listen_port": resolved_port,
        "quadlet": container_unit,
        "env_example": env_example,
        "oidc_callback_url": redirect_uri,
        "oidc_settings": oidc_settings,
        "tunnel_route_yaml": tunnel_route_yaml,
        "files": sorted(units.keys()),
        "units": units,
    }
