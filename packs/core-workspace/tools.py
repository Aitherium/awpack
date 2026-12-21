"""Core-8 Workspace MCP and agent tools (thin wrappers over ``adk.core_workspace``).

Every tool returns formatted JSON text, uses fast bounded timeouts, fails soft
when any individual service is offline, and enforces fail-closed Decision Card
approval gates for mutating external actions (mail send, shared room post,
file delete, company brain ingest).
"""

from __future__ import annotations

import json
from typing import Any

from adk import core_workspace as _cw


def _json_out(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True)


def core_status() -> str:
    """Return a live health/readiness snapshot of all 8 Core Pillars + ADK harness + Phone Twin."""
    return _json_out(_cw.core_status())


def core_search(query: str, scope: str = "personal", limit: int = 10) -> str:
    """Search across Company/Personal Brain (Nexus/awm), Docs (AitherOne), and Mail (AitherMail)."""
    return _json_out(_cw.core_search(query=query, scope=scope, limit=limit))


def core_browser_status() -> str:
    """Check local Obscura (:3000) and AitherBrowser (:8132) readiness."""
    return _json_out(_cw.core_browser_status())


def core_docs_list(project: str = "aitherium", limit: int = 50) -> str:
    """List documents stored in AitherOne (:8224)."""
    return _json_out(_cw.core_docs_list(project=project, limit=limit))


def core_docs_read(doc_id: str) -> str:
    """Read one AitherOne document by ID or slug."""
    return _json_out(_cw.core_docs_read(doc_id=doc_id))


def core_docs_save(
    title: str,
    content_md: str,
    doc_id: str = "",
    project: str = "aitherium",
    summary: str = "",
) -> str:
    """Create a new AitherOne document or update an existing one when ``doc_id`` is provided."""
    return _json_out(
        _cw.core_docs_save(
            title=title,
            content_md=content_md,
            doc_id=doc_id,
            project=project,
            summary=summary,
        )
    )


def core_files_list(path: str = "", limit: int = 100) -> str:
    """List files and folders through AitherStrata (:9445), defaulting to ~/AitherDrive/."""
    return _json_out(_cw.core_files_list(path=path, limit=limit))


def core_files_sync_status() -> str:
    """Inspect local-first sync status across AitherStrata (:9445), AitherOne (:8224), and ~/AitherDrive/."""
    return _json_out(_cw.core_files_sync_status())


def core_files_sync_now(scope: str = "") -> str:
    """Trigger an incremental local-first Core-8 sync run via AitherOne ``/api/sync/run`` (empty scope = auto)."""
    return _json_out(_cw.core_files_sync_now(scope=scope))


def core_files_delete(path: str, confirm_decision_id: str = "", reason: str = "") -> str:
    """Delete/trash a file via AitherStrata. Strictly gated: requires an approved Decision Card ID."""
    return _json_out(
        _cw.core_files_delete(
            path=path,
            confirm_decision_id=confirm_decision_id,
            reason=reason,
        )
    )


def core_calendar_list(date: str = "", month: str = "", include_tasks: bool = False) -> str:
    """List local calendar events (and optional tasks) from ``awnix_calendar_store``."""
    return _json_out(
        _cw.core_calendar_list(date=date, month=month, include_tasks=include_tasks)
    )


def core_calendar_add_event(
    title: str,
    date: str,
    start_time: str = "",
    end_time: str = "",
    notes: str = "",
    color: str = "#00E5FF",
    remind_min: int = 10,
) -> str:
    """Create an event in the local ``awnix_calendar_store`` (date format YYYY-MM-DD, time HH:MM)."""
    return _json_out(
        _cw.core_calendar_add_event(
            title=title,
            date=date,
            start_time=start_time,
            end_time=end_time,
            notes=notes,
            color=color,
            remind_min=remind_min,
        )
    )


def core_mail_status() -> str:
    """Check AitherMail (:8205) health and inbox statistics."""
    return _json_out(_cw.core_mail_status())


def core_mail_inbox(limit: int = 20, unread_only: bool = False, category: str = "") -> str:
    """List inbox messages from AitherMail (:8205)."""
    return _json_out(
        _cw.core_mail_inbox(limit=limit, unread_only=unread_only, category=category)
    )


def core_mail_search(query: str, limit: int = 20) -> str:
    """Search messages in the local AitherMail (:8205) inbox."""
    return _json_out(_cw.core_mail_search(query=query, limit=limit))


def core_mail_draft(
    to: str,
    subject: str,
    body: str,
    category: str = "outbound",
    priority: str = "normal",
) -> str:
    """Draft an outbound email + Decision Card proposal without sending."""
    return _json_out(
        _cw.core_mail_draft(
            to=to,
            subject=subject,
            body=body,
            category=category,
            priority=priority,
        )
    )


def core_mail_send(
    to: str,
    subject: str,
    body: str,
    confirm_decision_id: str = "",
    category: str = "outbound",
    priority: str = "normal",
    channels: list[str] | None = None,
) -> str:
    """Send an email via AitherMail. Strictly fail-closed: requires an approved ``confirm_decision_id``."""
    return _json_out(
        _cw.core_mail_send(
            to=to,
            subject=subject,
            body=body,
            confirm_decision_id=confirm_decision_id,
            category=category,
            priority=priority,
            channels=channels,
        )
    )


def core_room_messages(channel: str = "general", limit: int = 30) -> str:
    """Read messages from the local Sovereign Family/Company Room."""
    return _json_out(_cw.core_room_messages(channel=channel, limit=limit))


def core_room_post(
    message: str,
    channel: str = "general",
    scope: str = "company",
    broadcast: bool = False,
    confirm_decision_id: str = "",
) -> str:
    """Post a message to Sovereign Family/Company Room (shared/broadcast writes require Decision Card approval)."""
    return _json_out(
        _cw.core_room_post(
            message=message,
            channel=channel,
            scope=scope,
            broadcast=broadcast,
            confirm_decision_id=confirm_decision_id,
        )
    )


def core_brain_search(
    query: str,
    scope: str = "personal",
    limit: int = 10,
    sources: list[str] | None = None,
) -> str:
    """Search AitherNexus (:8225) + awbrain + awm with explicit scope ('personal' or 'company:<tenant>')."""
    return _json_out(
        _cw.core_brain_search(query=query, scope=scope, limit=limit, sources=sources)
    )


def core_brain_ingest(
    title: str,
    content: str,
    scope: str = "personal",
    tags: list[str] | None = None,
    source_pillar: str = "docs",
    collection: str = "general",
    tier: str = "L3",
    confirm_decision_id: str = "",
) -> str:
    """Ingest a document or note into AitherNexus (:8225). Shared company scope is Decision-Card gated."""
    return _json_out(
        _cw.core_brain_ingest(
            title=title,
            content=content,
            scope=scope,
            tags=tags,
            source_pillar=source_pillar,
            collection=collection,
            tier=tier,
            confirm_decision_id=confirm_decision_id,
        )
    )


def core_brain_ontology(scope: str = "") -> str:
    """Inspect AitherNexus (:8225) Company Brain ontology, scopes, workspaces, and graph stats."""
    return _json_out(_cw.core_brain_ontology(scope=scope))


def core_phone_status() -> str:
    """Inspect Virtual Phone Twin status via ``adk.desk_bridge`` (:47931)."""
    return _json_out(_cw.core_phone_status())


def core_phone_apps(refresh: bool = False) -> str:
    """List synced Android apps in Virtual Phone Twin via ``adk.desk_bridge``."""
    return _json_out(_cw.core_phone_apps(refresh=refresh))


def core_phone_open_app(pkg: str, open_panel: bool = True, serial: str = "") -> str:
    """Launch an Android app inside Virtual Phone Twin via ``adk.desk_bridge``."""
    return _json_out(
        _cw.core_phone_open_app(pkg=pkg, open_panel=open_panel, serial=serial)
    )


TOOLS = [
    core_status,
    core_search,
    core_browser_status,
    core_docs_list,
    core_docs_read,
    core_docs_save,
    core_files_list,
    core_files_sync_status,
    core_files_sync_now,
    core_files_delete,
    core_calendar_list,
    core_calendar_add_event,
    core_mail_status,
    core_mail_inbox,
    core_mail_search,
    core_mail_draft,
    core_mail_send,
    core_room_messages,
    core_room_post,
    core_brain_search,
    core_brain_ingest,
    core_brain_ontology,
    core_phone_status,
    core_phone_apps,
    core_phone_open_app,
]

__all__ = [fn.__name__ for fn in TOOLS] + ["TOOLS"]
