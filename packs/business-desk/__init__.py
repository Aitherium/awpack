# ruff: noqa: N999 -- the directory name IS the pack id (business-desk); it loads by file path
"""Aither Business Desk (`business-desk`) — Unified Non-Technical Business Agent Pack.

Exposes six clean, offline-capable tools wrapping ``adk.business_flavor`` and
``adk.shell.claude_export_ingest`` so any ``awdk`` agent, ``AitherDesk`` surface,
or ``OpenCopilot`` session can drive the full Business Desk experience:

    business_desk_status         privacy posture, AitherCore model, .WORKFORCE & savings
    business_desk_configure      company name, privacy mode, hosting platform & departments
    business_desk_select_model   hardware-adaptive AitherCore/Bits/Zeal/Bonsai pick
    business_desk_plan_twin      .WORKFORCE Managed Agent Twin plan for platform of choice
    business_desk_migrate_claude import Claude ZIP, Desktop MCP, or CLAUDE.md locally (0 bytes)
    business_desk_workspaces     openaw.org/one, openaw.org/business, Veil & AitherDesk links
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from adk.business_flavor import (
    build_twin_deployment_plan,
    build_workspace_links,
    configure_business_flavor,
    get_business_status,
    load_business_config,
    select_local_model_posture,
)
from adk.shell.claude_export_ingest import migrate_claude_workspace

logger = logging.getLogger("awpack.business_desk")

PACK_ID = "business-desk"
PACK_VERSION = "1.0.0"


def business_desk_status(
    ram_gb: Optional[float] = None, vram_gb: Optional[float] = None
) -> Dict[str, Any]:
    """Return Business Desk posture, local model, .WORKFORCE roster, links & savings."""
    return get_business_status(ram_gb=ram_gb, vram_gb=vram_gb)


def business_desk_configure(
    business_name: Optional[str] = None,
    workspace_slug: Optional[str] = None,
    privacy_mode: Optional[str] = None,
    hosting_platform: Optional[str] = None,
    cloud_provider: Optional[str] = None,
    team_seats: Optional[int] = None,
    enabled_departments: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Update Business Desk settings: privacy, hosting, .WORKFORCE roles & workspace."""
    return configure_business_flavor(
        business_name=business_name,
        workspace_slug=workspace_slug,
        privacy_mode=privacy_mode,
        hosting_platform=hosting_platform,
        cloud_provider=cloud_provider,
        team_seats=team_seats,
        enabled_departments=enabled_departments,
    )


def business_desk_select_model(
    ram_gb: Optional[float] = None,
    vram_gb: Optional[float] = None,
    gpu_name: str = "",
) -> Dict[str, Any]:
    """Recommend the best local model (AitherCore/Bits/Zeal/Bonsai) for this machine."""
    return select_local_model_posture(ram_gb=ram_gb, vram_gb=vram_gb, gpu_name=gpu_name)


def business_desk_plan_twin(
    platform_id: str = "desktop_self_hosted",
    business_name: str = "",
    workspace_slug: str = "",
    departments: Optional[List[str]] = None,
    privacy_mode: str = "sovereign",
    cloud_provider: str = "hetzner",
) -> Dict[str, Any]:
    """Generate a .WORKFORCE twin blueprint for Desktop, Office Box, VPS or managed cloud."""
    cfg = load_business_config()
    return build_twin_deployment_plan(
        platform_id=platform_id,
        business_name=business_name or cfg.business_name,
        workspace_slug=workspace_slug or cfg.workspace_slug,
        departments=departments,
        privacy_mode=privacy_mode,
        cloud_provider=cloud_provider,
    )


def business_desk_migrate_claude(
    export_zip: str = "",
    desktop_config: str = "",
    claude_md: str = "",
    business_name: str = "",
) -> Dict[str, Any]:
    """Import Claude ZIP, Desktop MCP config, or CLAUDE.md locally (0 bytes to cloud)."""
    return migrate_claude_workspace(
        export_zip=export_zip or None,
        desktop_config=desktop_config or None,
        claude_md=claude_md or None,
        business_name=business_name,
    )


def business_desk_workspaces(business_name: str = "", workspace_slug: str = "") -> Dict[str, Any]:
    """Return canonical openaw.org, aitherium.com, .WORKFORCE and AitherDesk links."""
    cfg = load_business_config()
    return build_workspace_links(
        business_name=business_name or cfg.business_name,
        workspace_slug=workspace_slug or cfg.workspace_slug,
    )


TOOLS = (
    business_desk_status,
    business_desk_configure,
    business_desk_select_model,
    business_desk_plan_twin,
    business_desk_migrate_claude,
    business_desk_workspaces,
)

_READ_TOOLS = {
    "business_desk_status",
    "business_desk_select_model",
    "business_desk_plan_twin",
    "business_desk_workspaces",
}


def register(registry: Any) -> int:
    """Register all six Aither Business Desk tools on an adk ToolRegistry."""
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
        except Exception as exc:  # noqa: BLE001
            logger.warning("%s: could not register %s (%s)", PACK_ID, fn.__name__, exc)
    return n
