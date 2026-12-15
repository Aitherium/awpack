"""Agent-callable awdk tool bindings for awdiscourse.

Security invariants:
- Target forum URL (`AWDISCOURSE_URL`) and API credentials come strictly from
  process environment (never caller-supplied per tool invocation).
- All mutating tools (`discourse_post_reply`, `discourse_create_topic`) pass
  through `awdiscourse.WriteGate` and fail closed unless an `approval_id` is
  supplied or the target category is listed in `AWDISCOURSE_BOT_ALLOW_CATEGORIES`.
- Zero secrets are returned in tool output.
"""
from __future__ import annotations

from typing import Any

from awdiscourse.client import DiscourseClient
from awdiscourse.models import OidcConfig
from awdiscourse.oidc import build_discourse_oidc_settings
from awdiscourse.quadlet import render_quadlets
from awdiscourse.safeguards import (
    compile_annual_report,
    verify_egress_lock,
    verify_seal_evidence,
)
from awdiscourse.signx import (
    SignXEvent,
    build_signx_oidc_settings,
    draft_signx_thread_note,
)


def _client() -> DiscourseClient:
    return DiscourseClient.from_env(explicit_operator_mode=False)


def discourse_about() -> dict[str, Any]:
    """Return site metadata, Discourse version, and forum statistics."""
    client = _client()
    info = client.about().to_dict()
    info["builtin_mcp"] = client.probe_builtin_mcp()
    return info


def discourse_categories(include_subcategories: bool = True) -> dict[str, Any]:
    """List categories and subcategories on the configured Discourse forum."""
    cats = _client().categories(include_subcategories=include_subcategories)
    return {"categories": [c.to_dict() for c in cats]}


def discourse_latest(
    category_slug: str | None = None,
    page: int = 0,
    limit: int = 20,
) -> dict[str, Any]:
    """List latest Discourse topics, optionally filtered by category slug."""
    topics = _client().latest_topics(
        category_slug=category_slug,
        page=int(page),
        limit=int(limit),
    )
    return {"topics": [t.to_dict() for t in topics]}


def discourse_topic(topic_id: int, max_posts: int = 30) -> dict[str, Any]:
    """Read a Discourse topic and its posts with plain-text bodies and URLs."""
    return _client().topic(int(topic_id), max_posts=int(max_posts)).to_dict()


def discourse_search(query: str, page: int = 1, limit: int = 20) -> dict[str, Any]:
    """Search topics and posts on the configured Discourse forum."""
    hits = _client().search(query, page=int(page), limit=int(limit))
    return {"hits": [h.to_dict() for h in hits]}


def discourse_draft_reply(
    topic_id: int,
    body: str,
    reply_to_post_number: int | None = None,
    citations: list[str] | None = None,
) -> dict[str, Any]:
    """Compose a cited Markdown reply draft without posting to the forum."""
    draft = _client().draft_reply(
        int(topic_id),
        body,
        reply_to_post_number=reply_to_post_number,
        citations=citations,
    )
    return draft.to_dict()


def discourse_post_reply(
    topic_id: int,
    body: str,
    reply_to_post_number: int | None = None,
    approval_id: str = "",
) -> dict[str, Any]:
    """Publish a reply to a Discourse topic (fail-closed behind WriteGate)."""
    return _client().create_post(
        int(topic_id),
        body,
        reply_to_post_number=reply_to_post_number,
        approval_id=approval_id,
    )


def discourse_create_topic(
    title: str,
    body: str,
    category_slug: str = "",
    tags: list[str] | None = None,
    approval_id: str = "",
) -> dict[str, Any]:
    """Create a new Discourse topic (fail-closed behind WriteGate)."""
    return _client().create_topic(
        title,
        body,
        category_slug=category_slug,
        tags=tags,
        approval_id=approval_id,
    )


def discourse_oidc_config(
    hostname: str,
    issuer: str = "https://idp.aitherium.com/identity",
    client_id: str = "awdiscourse-forums",
    groups_claim: str = "roles",
    enable_local_logins: bool = False,
) -> dict[str, Any]:
    """Emit Discourse core OpenID Connect settings without exposing secrets."""
    cfg = OidcConfig(
        hostname=hostname,
        issuer=issuer,
        client_id=client_id,
        enable_local_logins=enable_local_logins,
    )
    return {
        "oidc_config": cfg.to_dict(),
        "discourse_site_settings": build_discourse_oidc_settings(
            cfg, groups_claim=groups_claim
        ),
    }


def discourse_quadlet_render(
    hostname: str,
    admin_email: str,
    mode: str = "standalone",
    port: int = 8377,
    oidc_issuer: str = "https://idp.aitherium.com/identity",
    oidc_client_id: str = "awdiscourse-forums",
) -> dict[str, Any]:
    """Render Podman Quadlet unit contents for self-hosting Discourse on awnix/Linux."""
    bundle = render_quadlets(
        hostname=hostname,
        developer_emails=admin_email,
        mode=mode,
        listen_port=int(port),
        oidc_issuer=oidc_issuer,
        oidc_client_id=oidc_client_id,
    )
    return {
        "mode": bundle.mode,
        "hostname": bundle.hostname,
        "files": list(sorted(bundle.files.keys())),
        "units": bundle.files,
    }


def discourse_signx_oidc_config(
    hostname: str,
    issuer: str = "https://zeroauthy.aitherium.com",
    client_id: str = "sign-x-line",
) -> dict[str, Any]:
    """Emit sign-x-line OIDC RP configuration without exposing secrets."""
    return build_signx_oidc_settings(
        hostname=hostname,
        issuer=issuer,
        client_id=client_id,
    )


def discourse_signx_draft_note(
    topic_id: int,
    event_id: str,
    document_id: str,
    document_title: str,
    signer_email: str,
    event_type: str = "document.signed",
    signer_name: str = "",
    client_ref: str = "",
    receipt_sha256: str = "",
) -> dict[str, Any]:
    """Draft a Markdown audit note for a sign-x-line event without posting to Discourse."""
    ev = SignXEvent(
        event_id=event_id,
        event_type=event_type,
        document_id=document_id,
        document_title=document_title,
        signer_email=signer_email,
        signer_name=signer_name,
        client_ref=client_ref,
        discourse_topic_id=int(topic_id),
        verified=True,
    )
    return draft_signx_thread_note(
        _client(),
        ev,
        receipt_sha256=receipt_sha256,
    ).to_dict()


def discourse_safeguards_verify_egress(policy_path: str) -> dict[str, Any]:
    """Verify an awwall fail-closed egress policy for FTC 16 CFR 314.4(d)(1)."""
    return verify_egress_lock(policy_path)


def discourse_safeguards_verify_seal(
    evidence_dir: str,
    expect_key: str | None = None,
) -> dict[str, Any]:
    """Verify awseal Ed25519 evidence in a local safeguards directory for FTC 16 CFR 314.4(c)(7)."""
    return verify_seal_evidence(evidence_dir, expect_key=expect_key)


def discourse_safeguards_annual_report(
    firm_name: str,
    period: str,
    access_review: dict[str, Any],
    egress_check: dict[str, Any],
    seal_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile an FTC 16 CFR 314.4(i) annual safeguards report in Markdown."""
    return {
        "report_markdown": compile_annual_report(
            firm_name=firm_name,
            period=period,
            access_review=access_review,
            egress_check=egress_check,
            seal_status=seal_status,
        )
    }


def discourse_chat_channels(status: str = "open", limit: int = 50) -> dict[str, Any]:
    """List accessible Discourse Chat channels."""
    chs = _client().chat_channels(status=status, limit=int(limit))
    return {"channels": [c.to_dict() for c in chs]}


def discourse_chat_messages(
    channel_id: int,
    page_size: int = 30,
    target_message_id: int | None = None,
    direction: str = "",
) -> dict[str, Any]:
    """Read messages from a Discourse Chat channel."""
    msgs = _client().chat_messages(
        int(channel_id),
        page_size=int(page_size),
        target_message_id=target_message_id,
        direction=direction,
    )
    return {"messages": [m.to_dict() for m in msgs]}


def discourse_send_chat_message(
    channel_id: int,
    message: str,
    thread_id: int | None = None,
    in_reply_to_id: int | None = None,
    category_slug: str = "",
    approval_id: str = "",
) -> dict[str, Any]:
    """Send a Discourse Chat message (fail-closed behind WriteGate)."""
    return _client().send_chat_message(
        int(channel_id),
        message,
        thread_id=thread_id,
        in_reply_to_id=in_reply_to_id,
        category_slug=category_slug,
        approval_id=approval_id,
    )
