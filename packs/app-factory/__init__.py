"""AitherOS App Factory awdk tool pack.

Gives local agents (Atlas, Demiurge, Vera, Prospero) first-class tools to drive
AitherCommerce's ``/v1/shop/apps/*`` order desk: triage paid orders, scope briefs,
run composable ``aw-app-base`` + customer ``aw*`` brick builds, publish GitHub
repos/Pages (Amber-gated), draft/send customer comms, and push one-to-many
``awshare`` shared-brick updates.
"""
from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

PACK_ID = "app-factory"
PACK_VERSION = "0.1.0"


def _commerce_base() -> str:
    return (
        os.environ.get("AITHER_COMMERCE_URL")
        or os.environ.get("AITHER_SHOP_COMMERCE_URL")
        or "https://127.0.0.1:8252"
    ).rstrip("/")


def _internal_headers() -> Dict[str, str]:
    h = {"Content-Type": "application/json", "Accept": "application/json", "X-Caller-Type": "platform"}
    key = (os.environ.get("AITHER_INTERNAL_KEY") or os.environ.get("AITHER_INTERNAL_SECRET") or "").strip()
    if key:
        h["X-Internal-Key"] = key
    return h


def _ssl_ctx(url: str = "") -> ssl.SSLContext:
    for env_var in ("AITHER_CA_BUNDLE", "SSL_CERT_FILE"):
        ca_path = (os.environ.get(env_var) or "").strip()
        if ca_path and os.path.isfile(ca_path):
            return ssl.create_default_context(cafile=ca_path)
    ctx = ssl.create_default_context()
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower() if url else ""
    allow_insecure = (os.environ.get("AITHER_ALLOW_INSECURE_LOOPBACK") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if allow_insecure and host in ("127.0.0.1", "localhost", "::1"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _req(method: str, path: str, body: Optional[Dict[str, Any]] = None, timeout_s: float = 30.0) -> Dict[str, Any]:
    url = f"{_commerce_base()}/v1/shop/apps{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=_internal_headers(), method=method)
    ctx = _ssl_ctx(url) if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout_s, context=ctx) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        return {"ok": False, "status": exc.code, "error": detail}


def appfactory_queue_list(status: str = "", limit: int = 25) -> Dict[str, Any]:
    """List App Factory customer orders (optionally filtered by status: paid, revising, approved, delivered)."""
    qs = f"?limit={int(limit)}" + (f"&status={status}" if status else "")
    return _req("GET", f"/admin/orders{qs}")


def appfactory_scope_brief(app_name: str, brief: str, tier_id: str = "") -> Dict[str, Any]:
    """Run the App Factory Scoping Agent on a plain-English customer brief and return Spec YAML."""
    return _req("POST", "/scope", {"app_name": app_name, "brief": brief, "tier_id": tier_id})


def appfactory_build_order(order_id: str, allow_unpaid_dryrun: bool = False) -> Dict[str, Any]:
    """Build a paid customer order on aw-app-base, generate its aw* brick, and pack a verified awshare bundle."""
    return _req("POST", f"/admin/orders/{order_id}/build", {"allow_unpaid_dryrun": bool(allow_unpaid_dryrun)}, timeout_s=90.0)


def appfactory_publish_order(order_id: str, bypass_amber_gate: bool = False) -> Dict[str, Any]:
    """Publish a built customer order to GitHub + GitHub Pages (Amber-gated unless operator approved)."""
    return _req("POST", f"/admin/orders/{order_id}/publish", {"bypass_amber_gate": bool(bypass_amber_gate)}, timeout_s=90.0)


def appfactory_reply_customer(
    order_id: str,
    subject: str,
    body: str,
    bypass_amber_gate: bool = False,
) -> Dict[str, Any]:
    """Draft or send a customer comms email via AitherMail (Amber-gated by default)."""
    return _req(
        "POST",
        f"/admin/orders/{order_id}/reply",
        {"subject": subject, "body": body, "sender": "comms_agent", "bypass_amber_gate": bool(bypass_amber_gate)},
    )


def appfactory_release_base_update(
    version: str,
    changelog: str,
    bypass_amber_gate: bool = False,
) -> Dict[str, Any]:
    """Publish ONE verified aw-app-base update via awshare and notify every delivered/subscribed customer."""
    return _req(
        "POST",
        "/admin/releases",
        {"version": version, "changelog": changelog, "bypass_amber_gate": bool(bypass_amber_gate)},
        timeout_s=90.0,
    )


TOOLS = (
    appfactory_queue_list,
    appfactory_scope_brief,
    appfactory_build_order,
    appfactory_publish_order,
    appfactory_reply_customer,
    appfactory_release_base_update,
)

_READ_TOOLS = {"appfactory_queue_list", "appfactory_scope_brief"}


def register(registry: Any) -> int:
    """Register all six AitherOS App Factory tools on an adk ToolRegistry."""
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
        except Exception:
            pass
    return n
