"""Agent tools for planning, provisioning, and verifying sovereign instances."""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

_LOG = logging.getLogger("awpack.sovereign_provision")
DEFAULT_API_BASE = "https://api.aitherium.com"
_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,39}$")
_USER_AGENT = "aither-sovereign-provision/0.1.0"


def _resolve_auth(api_base: str = "", token_file: str = "") -> tuple[str, str]:
    base = (api_base or os.environ.get("AITHER_API_BASE") or DEFAULT_API_BASE).strip().rstrip("/")
    tok = (os.environ.get("AITHER_API_TOKEN") or os.environ.get("OPENAW_TOKEN") or "").strip()
    if tok:
        return base, tok
    path = Path(token_file).expanduser() if token_file else (Path.home() / ".aither" / "auth.json")
    if path.is_file():
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                active = str(doc.get("active_profile") or "default")
                profiles = doc.get("profiles") or {}
                prof = profiles.get(active) if isinstance(profiles, dict) else None
                if isinstance(prof, dict) and prof.get("access_token"):
                    return base, str(prof["access_token"]).strip()
                if doc.get("access_token"):
                    return base, str(doc["access_token"]).strip()
        except (OSError, ValueError) as exc:
            _LOG.debug("auth.json read skipped (%s): %s", path, exc)
    return base, ""


def _request(
    method: str,
    path: str,
    *,
    payload: Optional[dict[str, Any]] = None,
    api_base: str = "",
    token_file: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    base, tok = _resolve_auth(api_base=api_base, token_file=token_file)
    if not base.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        return {"ok": False, "error": "api_base must use https:// or loopback http://"}
    if not tok:
        return {
            "ok": False,
            "error": "auth_required",
            "message": "Run `adk login` or set AITHER_API_TOKEN to call Sovereign Provisioner.",
        }
    headers = {
        "Authorization": f"Bearer {tok}",
        "Accept": "application/json",
        "User-Agent": _USER_AGENT,
    }
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {"ok": True, "http_status": resp.status}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                parsed.setdefault("ok", False)
                parsed.setdefault("http_status", exc.code)
                return parsed
        except ValueError as parse_exc:
            _LOG.debug("non-JSON HTTP error response (%s): %s", exc.code, parse_exc)
        return {"ok": False, "http_status": exc.code, "error": body[:300] or str(exc)}
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {"ok": False, "error": f"request_failed: {exc}"}


def sovereign_plan_instance(
    tenant_slug: str,
    org_name: str = "",
    edition: str = "openaw_enterprise",
    provider: str = "hetzner",
    region: str = "ash",
    custom_domain: str = "",
    include_occupysaas: bool = True,
    include_company_brain: bool = True,
    include_workforce_twins: bool = True,
    gpu_nodes: int = 0,
    api_base: str = "",
) -> dict[str, Any]:
    """Dry-run plan for a sovereign openAW/AitherOS/UpRizeOS/FAIRIES instance (zero spend)."""
    slug = (tenant_slug or "").strip().lower()
    if not _SLUG_RE.match(slug):
        return {"ok": False, "error": "tenant_slug must match ^[a-z][a-z0-9-]{1,39}$"}
    return _request(
        "POST",
        "/v1/provision/sovereign-instance",
        payload={
            "tenant_slug": slug,
            "org_name": org_name or slug,
            "edition": edition,
            "provider": provider,
            "region": region,
            "custom_domain": custom_domain,
            "include_occupysaas": include_occupysaas,
            "include_company_brain": include_company_brain,
            "include_workforce_twins": include_workforce_twins,
            "gpu_nodes": gpu_nodes,
            "apply": False,
            "decision_card_approved": False,
        },
        api_base=api_base,
    )


def sovereign_deploy_instance(
    tenant_slug: str,
    org_name: str = "",
    edition: str = "openaw_enterprise",
    provider: str = "hetzner",
    region: str = "ash",
    custom_domain: str = "",
    include_occupysaas: bool = True,
    include_company_brain: bool = True,
    include_workforce_twins: bool = True,
    gpu_nodes: int = 0,
    decision_card_approved: bool = False,
    api_base: str = "",
) -> dict[str, Any]:
    """Provision a sovereign enterprise instance; fails closed without Decision Card approval."""
    slug = (tenant_slug or "").strip().lower()
    if not _SLUG_RE.match(slug):
        return {"ok": False, "error": "tenant_slug must match ^[a-z][a-z0-9-]{1,39}$"}
    if not decision_card_approved:
        return {
            "ok": False,
            "status": "decision_card_required",
            "tenant_slug": slug,
            "edition": edition,
            "provider": provider,
            "message": (
                "Deploying live sovereign infrastructure requires explicit Decision Card "
                "approval (decision_card_approved=True)."
            ),
        }
    return _request(
        "POST",
        "/v1/provision/sovereign-instance",
        payload={
            "tenant_slug": slug,
            "org_name": org_name or slug,
            "edition": edition,
            "provider": provider,
            "region": region,
            "custom_domain": custom_domain,
            "include_occupysaas": include_occupysaas,
            "include_company_brain": include_company_brain,
            "include_workforce_twins": include_workforce_twins,
            "gpu_nodes": gpu_nodes,
            "apply": True,
            "decision_card_approved": True,
        },
        api_base=api_base,
    )


def sovereign_list_instances(api_base: str = "") -> dict[str, Any]:
    """List provisioned sovereign tenant instances and live cloud provider readiness."""
    return _request("GET", "/v1/provision/sovereign-instances", api_base=api_base)


def sovereign_verify_instance_health(domain_or_url: str, timeout: float = 8.0) -> dict[str, Any]:
    """Verify a deployed sovereign openAW Enterprise instance responds healthy on /healthz."""
    raw = (domain_or_url or "").strip().rstrip("/")
    if not raw:
        return {"ok": False, "error": "domain_or_url is required"}
    url = raw if raw.startswith(("https://", "http://127.0.0.1", "http://localhost")) else (
        f"https://{raw}"
    )
    if not url.endswith("/healthz"):
        url = f"{url}/healthz"
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            data = json.loads(body) if body.strip() else {}
            return {
                "ok": resp.status == 200 and bool(data.get("ok", True)),
                "http_status": resp.status,
                "url": url,
                "health": data,
            }
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {"ok": False, "url": url, "error": f"health_probe_failed: {exc}"}
