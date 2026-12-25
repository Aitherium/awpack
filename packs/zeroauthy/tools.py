"""Stdlib-only ZeroAuthy OIDC discovery, health check, and openAW Space binding tools."""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

DEFAULT_ISSUER = "https://zeroauthy.aitherium.com"
DEFAULT_LOCAL_URL = "https://127.0.0.1:8443"
VALID_SPACE_ROLES = ("member", "contributor", "lead", "owner")
_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_ROLE_CLAIM_RE = re.compile(r"^[a-zA-Z0-9_.,:/-]{1,120}$")


def _normalize_https_url(raw: str, label: str = "URL") -> str:
    value = (raw or "").strip()
    if not value or len(value) > 512 or any(ch in value for ch in (" ", "\t", "\r", "\n", "\0")):
        raise ValueError(f"Invalid {label}: must be a valid https:// URL")
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Invalid {label}: must use https://")
    if parsed.username or parsed.password:
        raise ValueError(f"Invalid {label}: credentials are not allowed in URL")
    if not parsed.hostname:
        raise ValueError(f"Invalid {label}: missing hostname")
    return value.rstrip("/")


def _ssl_context_for(url: str) -> ssl.SSLContext:
    parsed = urllib.parse.urlparse(url)
    ctx = ssl.create_default_context()
    if (parsed.hostname or "").lower() in ("127.0.0.1", "localhost", "::1"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_get_json(url: str, timeout_s: float = 5.0) -> tuple[int, dict[str, Any] | None, str]:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "awpack-zeroauthy/0.2.0",
        },
    )
    ctx = _ssl_context_for(url)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=float(timeout_s)) as resp:
            status = int(resp.status)
            body = resp.read(262_144).decode("utf-8", errors="replace")
            data = json.loads(body)
            if not isinstance(data, dict):
                return status, None, "OIDC discovery document must be a JSON object"
            return status, data, ""
    except urllib.error.HTTPError as exc:
        return int(exc.code), None, f"HTTP {exc.code}"
    except ValueError as exc:
        return 0, None, f"invalid JSON: {exc}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, None, str(exc)


def _http_probe_status(url: str, timeout_s: float = 3.0) -> int:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "awpack-zeroauthy/0.2.0"},
    )
    ctx = _ssl_context_for(url)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=float(timeout_s)) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0


def zeroauthy_oidc_discovery(
    issuer: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Fetch and validate /.well-known/openid-configuration from a ZeroAuthy OIDC issuer."""
    raw_issuer = (issuer or os.environ.get("ZEROAUTHY_OIDC_ISSUER") or DEFAULT_ISSUER).strip()
    try:
        norm_issuer = _normalize_https_url(raw_issuer, "issuer")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    discovery_url = f"{norm_issuer}/.well-known/openid-configuration"
    status, doc, err = _http_get_json(discovery_url, timeout_s=timeout_s)
    if err or doc is None or status < 200 or status >= 300:
        return {
            "ok": False,
            "issuer": norm_issuer,
            "discovery_url": discovery_url,
            "http_status": status,
            "error": err or f"unexpected HTTP status {status}",
        }

    try:
        auth_ep = _normalize_https_url(str(doc.get("authorization_endpoint") or ""), "authorization_endpoint")
        token_ep = _normalize_https_url(str(doc.get("token_endpoint") or ""), "token_endpoint")
        userinfo_ep = (
            _normalize_https_url(str(doc["userinfo_endpoint"]), "userinfo_endpoint")
            if doc.get("userinfo_endpoint")
            else None
        )
        jwks_uri = (
            _normalize_https_url(str(doc["jwks_uri"]), "jwks_uri")
            if doc.get("jwks_uri")
            else None
        )
        end_session_ep = (
            _normalize_https_url(str(doc["end_session_endpoint"]), "end_session_endpoint")
            if doc.get("end_session_endpoint")
            else None
        )
        doc_issuer = (
            _normalize_https_url(str(doc["issuer"]), "discovery issuer")
            if doc.get("issuer")
            else norm_issuer
        )
    except ValueError as exc:
        return {
            "ok": False,
            "issuer": norm_issuer,
            "discovery_url": discovery_url,
            "http_status": status,
            "error": str(exc),
        }

    pkce_methods = [str(m) for m in (doc.get("code_challenge_methods_supported") or []) if isinstance(m, str)]
    scopes = [str(s) for s in (doc.get("scopes_supported") or []) if isinstance(s, str)]

    return {
        "ok": True,
        "http_status": status,
        "issuer": doc_issuer,
        "discovery_url": discovery_url,
        "authorization_endpoint": auth_ep,
        "token_endpoint": token_ep,
        "userinfo_endpoint": userinfo_ep,
        "jwks_uri": jwks_uri,
        "end_session_endpoint": end_session_ep,
        "pkce_s256_supported": "S256" in pkce_methods,
        "code_challenge_methods_supported": pkce_methods,
        "scopes_supported": scopes,
    }


def zeroauthy_health_check(
    base_url: str = "",
    local_url: str = "",
    timeout_s: float = 3.0,
) -> dict[str, Any]:
    """Probe ZeroAuthy public OIDC discovery, /admin/ console, and optional local container health."""
    raw_base = (base_url or os.environ.get("ZEROAUTHY_OIDC_ISSUER") or DEFAULT_ISSUER).strip()
    try:
        norm_base = _normalize_https_url(raw_base, "base_url")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    discovery_url = f"{norm_base}/.well-known/openid-configuration"
    admin_url = f"{norm_base}/admin/"
    discovery_status = _http_probe_status(discovery_url, timeout_s=timeout_s)
    admin_status = _http_probe_status(admin_url, timeout_s=timeout_s)

    local_probe_url = (local_url or os.environ.get("ZEROAUTHY_LOCAL_URL") or "").strip()
    local_status: int | None = None
    if local_probe_url:
        try:
            norm_local = _normalize_https_url(local_probe_url, "local_url")
            local_status = _http_probe_status(
                f"{norm_local}/.well-known/openid-configuration",
                timeout_s=timeout_s,
            )
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    healthy = discovery_status == 200 and admin_status in (200, 302, 303)
    return {
        "ok": True,
        "healthy": healthy,
        "base_url": norm_base,
        "discovery_url": discovery_url,
        "discovery_status": discovery_status,
        "admin_url": admin_url,
        "admin_status": admin_status,
        "local_status": local_status,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def zeroauthy_space_binding_template(
    project_slug: str,
    issuer: str = "",
    client_id: str = "",
    role_claim: str = "groups",
    role_map: dict[str, str] | None = None,
    auto_provision: bool = True,
    enabled: bool = True,
) -> dict[str, Any]:
    """Render a validated openAW Space ZeroAuthy OIDC RBAC binding payload (zero secrets)."""
    slug = (project_slug or "").strip()
    if not _SLUG_RE.match(slug):
        return {
            "ok": False,
            "error": "project_slug must be 1..64 alphanumeric/hyphen/underscore characters",
        }

    raw_issuer = (issuer or os.environ.get("ZEROAUTHY_OIDC_ISSUER") or DEFAULT_ISSUER).strip()
    try:
        norm_issuer = _normalize_https_url(raw_issuer, "issuer")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    claim = (role_claim or "groups").strip()
    if not _ROLE_CLAIM_RE.match(claim):
        return {"ok": False, "error": "role_claim contains unsupported characters"}

    cid = (client_id or "").strip()
    if len(cid) > 160:
        return {"ok": False, "error": "client_id must be at most 160 characters"}

    raw_map = role_map if role_map is not None else {
        f"{slug}-owners": "owner",
        f"{slug}-leads": "lead",
        f"{slug}-contributors": "contributor",
        f"{slug}-members": "member",
    }
    if not isinstance(raw_map, dict):
        return {"ok": False, "error": "role_map must be a dict mapping OIDC claim values to Space roles"}

    clean_map: dict[str, str] = {}
    for k, v in raw_map.items():
        ck = str(k or "").strip()
        rv = str(v or "").strip().lower()
        if not ck or len(ck) > 120:
            return {"ok": False, "error": "role_map keys must be 1..120 characters"}
        if rv not in VALID_SPACE_ROLES:
            return {
                "ok": False,
                "error": f"Invalid Space role {v!r}; allowed: {', '.join(VALID_SPACE_ROLES)}",
            }
        clean_map[ck] = rv

    payload = {
        "issuer": norm_issuer,
        "client_id": cid,
        "role_claim": claim,
        "role_map": clean_map,
        "auto_provision": bool(auto_provision),
        "enabled": bool(enabled),
    }

    return {
        "ok": True,
        "project_slug": slug,
        "endpoint": f"/api/projects/{slug}/integrations/zeroauthy",
        "method": "PUT",
        "required_space_role": "owner" if "owner" in clean_map.values() else "lead",
        "payload": payload,
        "callback_path": "/auth/zeroauthy/callback",
    }
