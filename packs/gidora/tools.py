"""Decision-Card-gated Gidora issue tracker tools & sovereign Quadlet templates.

Zero external dependencies (Python stdlib only). Wire-compatible with:
- cloudflare/openaw-app/src/workspace-gidora.js
- https://github.com/occupysaas/gidora (Apache-2.0)

Security invariants:
- gidora_issue_draft fails closed behind an explicit Decision Card gate
  (approved=True + non-empty decision_card_id) and writes a 0600 local ledger.
- gidora_verify_webhook_signature performs constant-time HMAC-SHA256 verification
  for X-Gidora-Signature ("sha256=<hex>") and never echoes secrets.
- gidora_quadlet_render emits placeholder secret references only.
"""

from __future__ import annotations

import hashlib
import hmac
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

DEFAULT_GIDORA_IMAGE = (
    "ghcr.io/occupysaas/gidora:"
    "sha256-4c819953a3aef65f2ffcd8b9b8f7db86c7bb75e28e2d7cb5575233232281fc5e"
)
DEFAULT_GIDORA_PORT = 8080
GIDORA_OIDC_CALLBACK_PATH = "/rest/gidora/1/oidc/callback"

VALID_STATUSES = ("todo", "in_progress", "in_review", "blocked", "done", "cancelled")
VALID_PRIORITIES = ("lowest", "low", "medium", "high", "highest", "critical")
VALID_TYPES = ("task", "bug", "story", "epic", "subtask")

_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+$")
_PROJ_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,15}$")
_ISSUE_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,15}-\d{1,8}$")


def _resolve_ledger(ledger_path: str = "") -> Path:
    path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "gidora" / "gidora_issues.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _read_ledger(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"issues": [], "pending_cards": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            data.setdefault("issues", [])
            data.setdefault("pending_cards", [])
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read Gidora ledger %s: %s", path, exc)
    return {"issues": [], "pending_cards": []}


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


def _next_issue_key(issues: list[dict[str, Any]], project_key: str) -> str:
    prefix = f"{project_key}-"
    max_num = 0
    for item in issues:
        if not isinstance(item, dict):
            continue
        key = str(item.get("issue_key", ""))
        if key.startswith(prefix):
            tail = key[len(prefix) :]
            if tail.isdigit():
                max_num = max(max_num, int(tail))
    return f"{prefix}{max_num + 1}"


def _fetch_live_issues(
    gidora_url: str,
    jql: str = "",
    limit: int = 50,
    timeout_s: float = 5.0,
) -> tuple[bool, list[dict[str, Any]], str]:
    base = gidora_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme != "https" or not parsed.netloc:
        return False, [], "gidora_url must be a valid https:// URL"
    if parsed.username or parsed.password:
        return False, [], "gidora_url must not contain embedded credentials"
    params = urllib.parse.urlencode({"jql": jql, "maxResults": max(1, min(200, limit))})
    req_url = f"{base}/rest/api/3/search?{params}"
    headers = {"Accept": "application/json", "User-Agent": "awpack-gidora/0.1.0"}
    token = os.environ.get("GIDORA_API_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(req_url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=max(1.0, float(timeout_s))) as resp:
            body = resp.read(1_048_576).decode("utf-8", errors="replace")
            data = json.loads(body)
            raw_issues = data.get("issues", []) if isinstance(data, dict) else []
            return True, list(raw_issues), ""
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return False, [], str(exc)


def gidora_list_issues(
    project_key: str = "",
    status: str = "",
    priority: str = "",
    assignee: str = "",
    sprint: str = "",
    query: str = "",
    limit: int = 50,
    gidora_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """List and filter Gidora issues from the local 0600 ledger or a live HTTPS server."""
    lim = max(1, min(200, int(limit)))
    if (gidora_url or "").strip():
        ok, live_issues, err = _fetch_live_issues(
            gidora_url=gidora_url,
            jql=query,
            limit=lim,
            timeout_s=timeout_s,
        )
        if not ok:
            return {"ok": False, "source": "live", "error": err}
        return {
            "ok": True,
            "source": "live",
            "count": len(live_issues),
            "issues": live_issues[:lim],
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    pk = (project_key or "").strip().upper()
    st = (status or "").strip().lower()
    pr = (priority or "").strip().lower()
    asg = (assignee or "").strip().lower()
    spr = (sprint or "").strip().lower()
    q = (query or "").strip().lower()

    matched: list[dict[str, Any]] = []
    for item in ledger.get("issues", []):
        if not isinstance(item, dict):
            continue
        if pk and str(item.get("project_key", "")).upper() != pk:
            continue
        if st and str(item.get("status", "")).lower() != st:
            continue
        if pr and str(item.get("priority", "")).lower() != pr:
            continue
        if asg and str(item.get("assignee", "")).lower() != asg:
            continue
        if spr and str(item.get("sprint", "")).lower() != spr:
            continue
        if q:
            hay = " ".join(
                [
                    str(item.get("issue_key", "")),
                    str(item.get("summary", "")),
                    str(item.get("description", "")),
                ]
            ).lower()
            if q not in hay:
                continue
        matched.append(item)

    matched.sort(key=lambda r: str(r.get("updated_at", "")), reverse=True)
    return {
        "ok": True,
        "source": "local_ledger",
        "ledger_path": str(path),
        "count": len(matched[:lim]),
        "issues": matched[:lim],
    }


def gidora_issue_draft(
    summary: str,
    project_key: str = "GID",
    issue_key: str = "",
    description: str = "",
    status: str = "todo",
    priority: str = "medium",
    issue_type: str = "task",
    assignee: str = "",
    sprint: str = "",
    labels: list[str] | None = None,
    approved: bool = False,
    decision_card_id: str = "",
    ledger_path: str = "",
) -> dict[str, Any]:
    """Create or update a Gidora issue behind a fail-closed Decision Card gate."""
    clean_summary = (summary or "").strip()
    if len(clean_summary) < 2:
        return {"ok": False, "error": "summary must be at least 2 characters"}

    pk = (project_key or "GID").strip().upper()
    if not _PROJ_KEY_RE.match(pk):
        return {"ok": False, "error": f"Invalid project_key: {project_key!r}"}

    st = (status or "todo").strip().lower()
    if st not in VALID_STATUSES:
        return {"ok": False, "error": f"status must be one of {VALID_STATUSES}"}

    pr = (priority or "medium").strip().lower()
    if pr not in VALID_PRIORITIES:
        return {"ok": False, "error": f"priority must be one of {VALID_PRIORITIES}"}

    it = (issue_type or "task").strip().lower()
    if it not in VALID_TYPES:
        return {"ok": False, "error": f"issue_type must be one of {VALID_TYPES}"}

    explicit_key = (issue_key or "").strip().upper()
    if explicit_key and not _ISSUE_KEY_RE.match(explicit_key):
        return {"ok": False, "error": f"Invalid issue_key: {issue_key!r}"}

    clean_labels = sorted(
        {str(x).strip().lower()[:40] for x in (labels or []) if str(x).strip()}
    )

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()
    resolved_key = explicit_key or _next_issue_key(ledger["issues"], pk)

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_gidora_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "gidora_issue_draft",
            "project_key": pk,
            "issue_key": resolved_key,
            "summary": clean_summary,
            "status": st,
            "priority": pr,
            "issue_type": it,
            "assignee": (assignee or "").strip(),
            "sprint": (sprint or "").strip(),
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
            "issue_key": resolved_key,
            "mutated": False,
            "approval_hint": (
                "Re-invoke gidora_issue_draft with approved=True, "
                f"decision_card_id={card_id!r}, issue_key={resolved_key!r} "
                "after owner confirmation."
            ),
        }

    issues = ledger["issues"]
    existing = next(
        (
            e
            for e in issues
            if isinstance(e, dict) and str(e.get("issue_key", "")).upper() == resolved_key
        ),
        None,
    )

    if existing is not None:
        existing["summary"] = clean_summary
        existing["description"] = (description or "").strip()
        existing["status"] = st
        existing["priority"] = pr
        existing["issue_type"] = it
        existing["assignee"] = (assignee or "").strip()
        existing["sprint"] = (sprint or "").strip()
        existing["labels"] = clean_labels
        existing["decision_card_id"] = decision_card_id.strip()
        existing["updated_at"] = now
        issue = existing
        action = "updated"
    else:
        issue = {
            "id": f"gis_{secrets.token_hex(5)}",
            "project_key": pk,
            "issue_key": resolved_key,
            "summary": clean_summary,
            "description": (description or "").strip(),
            "status": st,
            "priority": pr,
            "issue_type": it,
            "assignee": (assignee or "").strip(),
            "sprint": (sprint or "").strip(),
            "labels": clean_labels,
            "decision_card_id": decision_card_id.strip(),
            "created_at": now,
            "updated_at": now,
        }
        issues.append(issue)
        action = "created"

    _write_ledger_0600(path, ledger)
    return {
        "ok": True,
        "status": action,
        "mutated": True,
        "issue": issue,
        "ledger_path": str(path),
    }


def gidora_verify_webhook_signature(
    raw_body: str,
    signature_header: str,
    webhook_secret: str = "",
    env_var: str = "GIDORA_WEBHOOK_SECRET",
) -> dict[str, Any]:
    """Constant-time HMAC-SHA256 verification for X-Gidora-Signature webhooks."""
    secret = (webhook_secret or os.environ.get(env_var, "") or "").strip()
    sig = (signature_header or "").strip()

    if not secret:
        return {
            "ok": False,
            "verified": False,
            "error": "webhook_secret_missing",
            "detail": f"Provide webhook_secret or set {env_var} in environment.",
        }
    if not sig or not sig.lower().startswith("sha256="):
        return {
            "ok": True,
            "verified": False,
            "reason": "missing_or_malformed_sha256_header",
        }

    body_bytes = (raw_body or "").encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    verified = hmac.compare_digest(sig.lower(), expected.lower())

    out: dict[str, Any] = {
        "ok": True,
        "verified": verified,
        "algorithm": "hmac-sha256",
        "header": "X-Gidora-Signature",
    }
    if not verified:
        out["reason"] = "signature_mismatch"
        return out

    try:
        payload = json.loads(raw_body)
    except ValueError:
        payload = None

    if isinstance(payload, dict):
        issue = payload.get("issue") if isinstance(payload.get("issue"), dict) else {}
        event_id = str(payload.get("event_id") or payload.get("id") or "").strip()
        if not event_id:
            event_id = f"gidora-{hashlib.sha256(body_bytes).hexdigest()[:12]}"
        out["event"] = {
            "event_id": event_id,
            "event_type": str(
                payload.get("event_type")
                or payload.get("webhookEvent")
                or payload.get("event")
                or ""
            ).strip(),
            "issue_key": str(
                payload.get("issue_key") or issue.get("key") or payload.get("key") or ""
            )
            .strip()
            .upper(),
            "summary": str(payload.get("summary") or issue.get("summary") or "").strip(),
            "status": str(payload.get("status") or issue.get("status") or "").strip(),
        }
    return out


def gidora_quadlet_render(
    hostname: str = "gidora.aitherium.com",
    listen_port: int = DEFAULT_GIDORA_PORT,
    oidc_issuer: str = "https://zeroauthy.aitherium.com/",
    oidc_client_id: str = "gidora",
    oidc_name: str = "ZeroAuthy SSO",
    network_name: str = "aither-network.network",
    image: str = DEFAULT_GIDORA_IMAGE,
    env_file: str = "/etc/aither/aither-gidora.env",
    slice_name: str = "aither.slice",
    tunnel_origin_host: str = "10.89.2.1",
    openaw_webhook_url: str = "",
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

    port = int(listen_port)
    if port < 1 or port > 65535:
        return {"ok": False, "error": f"listen_port must be 1..65535, got {port}"}

    issuer = (oidc_issuer or "").strip()
    if not issuer.startswith("https://"):
        return {"ok": False, "error": f"oidc_issuer must use https://, got {oidc_issuer!r}"}
    if not issuer.endswith("/"):
        issuer = issuer + "/"

    cid = (oidc_client_id or "").strip()
    if not cid:
        return {"ok": False, "error": "oidc_client_id must not be empty"}

    redirect_uri = f"https://{host}{GIDORA_OIDC_CALLBACK_PATH}"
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

    webhook_target = (openaw_webhook_url or "").strip() or (
        "https://www.openaw.org/api/projects/<space-slug>/integrations/gidora/webhook"
    )

    container_unit = f"""# Generated by awpack/packs/gidora gidora_quadlet_render
# Place in /etc/containers/systemd/aither-gidora.container
[Unit]
Description=Gidora Sovereign Issue Tracker (OccupySaaS Apache-2.0)
After=network-online.target
Wants=network-online.target

[Container]
ContainerName=aither-gidora
Image={image}
Network={network_name}
NetworkAlias=aither-gidora
PublishPort=127.0.0.1:{port}:8080
PublishPort={tunnel_origin_host}:{port}:8080
Environment=GIDORA_ADDR=:8080
Environment=GIDORA_URL=https://{host}
Environment=GIDORA_OIDC_ISSUER={issuer}
Environment=GIDORA_OIDC_CLIENT_ID={cid}
Environment=GIDORA_OIDC_NAME={(oidc_name or "ZeroAuthy SSO").strip()}
EnvironmentFile={env_file}
PodmanArgs=--memory=1024m

[Service]
Slice={slice_name}
Restart=always
TimeoutStartSec=90

[Install]
WantedBy=multi-user.target
"""

    env_example = f"""# Runtime secrets for aither-gidora ({env_file}, chmod 0600)
# Never commit real secrets to git.
GIDORA_DATABASE_URL=postgres://gidora:<SET_FROM_SECRET_STORE>@postgres:5432/gidora
GIDORA_OIDC_CLIENT_SECRET=<SET_FROM_SECRET_STORE>
GIDORA_WEBHOOK_SECRET=<SET_FROM_SECRET_STORE>
GIDORA_OPENAW_WEBHOOK_URL={webhook_target}
"""

    tunnel_route_yaml = f"""  # Paste into AitherOS/config/tunnel-routes.yaml under `routes:`:
  - hostname: "{host}"
    service: "http://{tunnel_origin_host}:{port}"
    description: "Gidora Sovereign Issue Tracker (ZeroAuthy OIDC + HMAC-SHA256 webhooks)"
    health_check: /
    critical: false
"""

    units = {
        "aither-gidora.container": container_unit,
        "aither-gidora.env.example": env_example,
        "zeroauthy-oidc.json": json.dumps(oidc_settings, indent=2) + "\n",
        "tunnel-routes.snippet.yaml": tunnel_route_yaml,
    }

    return {
        "ok": True,
        "hostname": host,
        "listen_port": port,
        "oidc_callback_url": redirect_uri,
        "oidc_settings": oidc_settings,
        "tunnel_route_yaml": tunnel_route_yaml,
        "files": sorted(units.keys()),
        "units": units,
    }
