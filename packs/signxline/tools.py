"""Decision-Card-gated SignXLine (sign-x-line) eSign tools & sovereign Quadlet templates.

Zero external dependencies (Python stdlib only). Wire-compatible with:
- awdiscourse/signx.py
- cloudflare/openaw-app/src/workspace-signx.js

Security invariants:
- signx_envelope_draft fails closed behind an explicit Decision Card gate
  (approved=True + non-empty decision_card_id) and persists only to a 0600 local ledger.
- signx_verify_webhook_signature performs constant-time HMAC-SHA256 verification and
  never echoes secrets or expected signatures in tool outputs.
- signx_quadlet_render emits placeholder secret references only (zero hardcoded secrets).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

SIGNX_ROLES_CLAIM = "https://doikayt.org/claims/roles"
DEFAULT_SIGNX_IMAGE = "ghcr.io/doikayt/sign-x-line:latest"
DEFAULT_SIGNX_PORT = 8380
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SHA256_HEX_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+$")


def _resolve_ledger(ledger_path: str = "") -> Path:
    path = (
        Path(ledger_path).expanduser()
        if (ledger_path or "").strip()
        else Path.home() / ".aither" / "signx" / "signx_envelopes.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _read_ledger(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"envelopes": [], "pending_cards": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            data.setdefault("envelopes", [])
            data.setdefault("pending_cards", [])
            return data
    except (OSError, ValueError) as exc:
        logger.debug("Could not read SignX ledger %s: %s", path, exc)
    return {"envelopes": [], "pending_cards": []}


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


def signx_envelope_draft(
    document_title: str,
    signer_name: str,
    signer_email: str,
    document_id: str = "",
    linked_deal_id: str = "",
    sha256_digest: str = "",
    client_ref: str = "",
    notes: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    ledger_path: str = "",
) -> dict[str, Any]:
    """Draft or update a SignXLine eSign envelope behind a fail-closed Decision Card gate."""
    title = (document_title or "").strip()
    sname = (signer_name or "").strip()
    semail = (signer_email or "").strip().lower()
    digest = (sha256_digest or "").strip().lower()
    doc_id = (document_id or "").strip()
    deal_id = (linked_deal_id or "").strip()
    cref = (client_ref or "").strip()

    if not title or not sname or not _EMAIL_RE.match(semail):
        return {
            "ok": False,
            "error": "document_title, signer_name, and valid signer_email are required",
        }
    if digest and not _SHA256_HEX_RE.match(digest):
        return {
            "ok": False,
            "error": "sha256_digest must be a 64-character hex SHA-256 string",
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    now = datetime.now(timezone.utc).isoformat()
    resolved_doc_id = doc_id or f"doc_{secrets.token_hex(5)}"

    if not approved or not (decision_card_id or "").strip():
        card_id = f"dc_signx_{secrets.token_hex(5)}"
        proposal = {
            "card_id": card_id,
            "action": "signx_envelope_draft",
            "document_id": resolved_doc_id,
            "document_title": title,
            "signer_name": sname,
            "signer_email": semail,
            "linked_deal_id": deal_id,
            "sha256_digest": digest,
            "client_ref": cref,
            "created_at": now,
        }
        ledger["pending_cards"].append(proposal)
        _write_ledger_0600(path, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "document_id": resolved_doc_id,
            "mutated": False,
            "approval_hint": (
                f"Re-invoke signx_envelope_draft with approved=True, "
                f"decision_card_id={card_id!r}, document_id={resolved_doc_id!r} "
                "after owner confirmation."
            ),
        }

    envelopes = ledger["envelopes"]
    existing = next(
        (
            e
            for e in envelopes
            if isinstance(e, dict) and str(e.get("document_id", "")) == resolved_doc_id
        ),
        None,
    )

    manifest_seed = json.dumps(
        {
            "document_id": resolved_doc_id,
            "document_title": title,
            "signer_email": semail,
            "linked_deal_id": deal_id,
            "sha256_digest": digest,
        },
        sort_keys=True,
    ).encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_seed).hexdigest()

    if existing is not None:
        existing["document_title"] = title
        existing["signer_name"] = sname
        existing["signer_email"] = semail
        existing["linked_deal_id"] = deal_id or existing.get("linked_deal_id", "")
        existing["sha256_digest"] = digest or existing.get("sha256_digest", "")
        existing["client_ref"] = cref or existing.get("client_ref", "")
        existing["notes"] = (notes or "").strip()
        existing["decision_card_id"] = decision_card_id.strip()
        existing["manifest_sha256"] = manifest_sha256
        existing["updated_at"] = now
        envelope = existing
        action = "updated"
    else:
        envelope = {
            "envelope_id": f"sxe_{secrets.token_hex(5)}",
            "document_id": resolved_doc_id,
            "document_title": title,
            "signer_name": sname,
            "signer_email": semail,
            "status": "draft",
            "linked_deal_id": deal_id,
            "sha256_digest": digest,
            "client_ref": cref,
            "notes": (notes or "").strip(),
            "decision_card_id": decision_card_id.strip(),
            "manifest_sha256": manifest_sha256,
            "created_at": now,
            "updated_at": now,
        }
        envelopes.append(envelope)
        action = "created"

    _write_ledger_0600(path, ledger)
    return {
        "ok": True,
        "status": action,
        "mutated": True,
        "envelope": envelope,
        "ledger_path": str(path),
    }


def signx_verify_webhook_signature(
    raw_body: str,
    signature_header: str,
    webhook_secret: str = "",
    env_var: str = "SIGNX_WEBHOOK_SECRET",
) -> dict[str, Any]:
    """Constant-time HMAC-SHA256 verification for sign-x-line webhooks (zero secret leaks)."""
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
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    verified = hmac.compare_digest(sig.lower(), expected.lower())

    out: dict[str, Any] = {
        "ok": True,
        "verified": verified,
        "algorithm": "hmac-sha256",
        "accepted_headers": ["X-SignX-Signature", "X-Webhook-Signature"],
    }
    if not verified:
        out["reason"] = "signature_mismatch"
        return out

    # Parse normalized event metadata when payload is valid sign-x-line JSON
    try:
        payload = json.loads(raw_body)
    except ValueError:
        payload = None

    if isinstance(payload, dict):
        doc = payload.get("document") if isinstance(payload.get("document"), dict) else {}
        env_obj = payload.get("envelope") if isinstance(payload.get("envelope"), dict) else {}
        signer = payload.get("signer") if isinstance(payload.get("signer"), dict) else {}
        event_id = str(payload.get("event_id") or payload.get("id") or "").strip()
        if not event_id:
            event_id = f"signx-{hashlib.sha256(body_bytes).hexdigest()[:12]}"
        out["event"] = {
            "event_id": event_id,
            "event_type": str(payload.get("event_type") or payload.get("event") or "").strip(),
            "document_id": str(payload.get("document_id") or doc.get("id") or env_obj.get("id") or "").strip(),
            "document_title": str(payload.get("document_title") or doc.get("title") or env_obj.get("title") or "").strip(),
            "signer_email": str(payload.get("signer_email") or signer.get("email") or "").strip(),
            "signer_name": str(payload.get("signer_name") or signer.get("name") or "").strip(),
            "client_ref": str(payload.get("client_ref") or env_obj.get("client_ref") or "").strip(),
            "signed_at": str(payload.get("signed_at") or env_obj.get("signed_at") or "").strip(),
            "sha256_digest": str(
                payload.get("sha256_digest")
                or doc.get("sha256_digest")
                or payload.get("sha256")
                or ""
            ).strip(),
        }
    return out


def signx_quadlet_render(
    hostname: str = "signx.aitherium.com",
    listen_port: int = DEFAULT_SIGNX_PORT,
    oidc_issuer: str = "https://zeroauthy.aitherium.com",
    oidc_client_id: str = "sign-x-line",
    network_name: str = "aither-network.network",
    image: str = DEFAULT_SIGNX_IMAGE,
    data_root: str = "/var/lib/aither/signxline",
    env_file: str = "/etc/aither/aither-signxline.env",
    slice_name: str = "aither.slice",
    tunnel_origin_host: str = "",
    openaw_webhook_url: str = "",
) -> dict[str, Any]:
    """Render sovereign Podman Quadlet + ZeroAuthy OIDC + tunnel-routes.yaml snippet (zero secrets)."""
    host = (hostname or "").strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    if not host or not _HOST_RE.match(host):
        return {"ok": False, "error": f"Invalid hostname: {hostname!r}"}

    port = int(listen_port)
    if port < 1 or port > 65535:
        return {"ok": False, "error": f"listen_port must be 1..65535, got {port}"}

    issuer = (oidc_issuer or "").strip().rstrip("/")
    if not issuer.startswith("https://"):
        return {"ok": False, "error": f"oidc_issuer must use https://, got {oidc_issuer!r}"}

    cid = (oidc_client_id or "").strip()
    if not cid:
        return {"ok": False, "error": "oidc_client_id must not be empty"}

    oidc_settings: dict[str, Any] = {
        "issuer": issuer,
        "discovery_url": f"{issuer}/.well-known/openid-configuration",
        "client_id": cid,
        "client_secret": "<SET_FROM_SECRET_STORE>",
        "redirect_uri": f"https://{host}/auth/oidc/callback",
        "post_logout_redirect_uri": f"https://{host}/",
        "scopes": ["openid", "profile", "email"],
        "roles_claim": SIGNX_ROLES_CLAIM,
        "use_pkce": True,
        "rp_initiated_logout": True,
    }

    webhook_target = (openaw_webhook_url or "").strip() or (
        "https://www.openaw.org/api/projects/<space-slug>/integrations/signx/webhook"
    )

    origin_host = (tunnel_origin_host or "").strip()
    extra_publish_line = f"\nPublishPort={origin_host}:{port}:{port}" if origin_host else ""
    tunnel_service_host = origin_host or "127.0.0.1"

    container_unit = f"""# Generated by awpack/packs/signxline signx_quadlet_render
# Place in /etc/containers/systemd/aither-signxline.container
[Unit]
Description=SignXLine Sovereign eSignature Service (sign-x-line)
After=network-online.target
Wants=network-online.target

[Container]
ContainerName=aither-signxline
Image={image}
Network={network_name}
NetworkAlias=aither-signxline
PublishPort=127.0.0.1:{port}:{port}{extra_publish_line}
Environment=SIGNX_LISTEN_ADDR=0.0.0.0:{port}
Environment=SIGNX_PUBLIC_URL=https://{host}
Environment=SIGNX_OIDC_ISSUER={issuer}
Environment=SIGNX_OIDC_CLIENT_ID={cid}
Environment=SIGNX_OIDC_REDIRECT_URI=https://{host}/auth/oidc/callback
Environment=SIGNX_OIDC_ROLES_CLAIM={SIGNX_ROLES_CLAIM}
EnvironmentFile={env_file}
Volume={data_root}:/data:Z
PodmanArgs=--memory=1024m --read-only=false

[Service]
Slice={slice_name}
Restart=always
TimeoutStartSec=90

[Install]
WantedBy=multi-user.target
"""

    env_example = f"""# Sovereign runtime secrets for aither-signxline (install at {env_file} with chmod 0600)
# Never commit real secrets to git.
SIGNX_OIDC_CLIENT_SECRET=<SET_FROM_SECRET_STORE>
SIGNX_WEBHOOK_SECRET=<SET_FROM_SECRET_STORE>
SIGNX_SESSION_SECRET=<SET_FROM_SECRET_STORE>
SIGNX_OPENAW_WEBHOOK_URL={webhook_target}
"""

    tunnel_route_yaml = f"""  # Paste into tunnel-routes.yaml under `routes:` (before wildcard):
  - hostname: "{host}"
    service: "http://{tunnel_service_host}:{port}"
    description: "SignXLine Sovereign eSignature (sign-x-line, ZeroAuthy OIDC + HMAC-SHA256 webhooks)"
    health_check: /health
    critical: false
"""

    units = {
        "aither-signxline.container": container_unit,
        "aither-signxline.env.example": env_example,
        "zeroauthy-oidc.json": json.dumps(oidc_settings, indent=2) + "\n",
        "tunnel-routes.snippet.yaml": tunnel_route_yaml,
    }

    return {
        "ok": True,
        "hostname": host,
        "listen_port": port,
        "oidc_roles_claim": SIGNX_ROLES_CLAIM,
        "oidc_settings": oidc_settings,
        "tunnel_route_yaml": tunnel_route_yaml,
        "files": sorted(units.keys()),
        "units": units,
    }
