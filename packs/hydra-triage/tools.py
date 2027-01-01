"""Hydra Autonomous Triage & Fix Loop agent tools.

Delegates directly to the canonical engine in
``AitherOS/lib/orchestration/hydra_ops_orchestrator.py`` (loaded directly via
``importlib.util.spec_from_file_location`` so it works standalone from any cwd
or empty ``PYTHONPATH`` without booting ``AitherOS/lib/__init__.py``).

Security invariants:
- Target repository allowlist is strictly server-controlled (never widened via
  any LLM-callable tool parameter).
- Prompt injection in untrusted email subject/body cannot override target_repo,
  bypass awzeal_microsec/Ignis, or skip the mandatory awdesk Decision Card.
- All optional upstream URLs fail closed via validate_upstream_url.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_STANDALONE_MOD_KEY = "_aither_hydra_ops_orchestrator_standalone"


def _import_orchestrator_module():
    """Load canonical hydra_ops_orchestrator without triggering AitherOS/lib/__init__.py."""
    for mod_key in (
        "AitherOS.lib.orchestration.hydra_ops_orchestrator",
        _STANDALONE_MOD_KEY,
    ):
        existing = sys.modules.get(mod_key)
        if existing is not None:
            return existing

    repo_root = Path(__file__).resolve().parents[3]
    orch_path = repo_root / "AitherOS" / "lib" / "orchestration" / "hydra_ops_orchestrator.py"
    spec = importlib.util.spec_from_file_location(_STANDALONE_MOD_KEY, orch_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not locate {orch_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_STANDALONE_MOD_KEY] = mod
    spec.loader.exec_module(mod)
    return mod


def _default_state_path(state_path: str = "") -> Path:
    raw = str(state_path or "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".aither" / "hydra_triage" / "state.json"


def _server_allowed_repos(mod: Any) -> frozenset[str]:
    """Return server-controlled repo allowlist (env var can only narrow default)."""
    base = frozenset(mod.DEFAULT_TRIAGE_ALLOWED_REPOS)
    env_raw = os.environ.get("AITHER_HYDRA_TRIAGE_ALLOWED_REPOS", "").strip()
    if not env_raw:
        return base
    requested = frozenset(item.strip() for item in env_raw.split(",") if item.strip())
    narrowed = base & requested
    return narrowed


def _parse_attachments(raw: str = "") -> list[str]:
    text = str(raw or "").strip()
    if not text:
        return []
    return [item.strip() for item in text.split(",") if item.strip()]


def hydra_triage_security_incident(
    *,
    incident_id: str,
    sender: str,
    subject: str,
    body: str,
    target_repo: str = "Aitherium/AitherOS",
    workspace_id: str = "default",
    attachments_csv: str = "",
    servidora_url: str = "",
    gidora_url: str = "",
    fusion_url: str = "",
    state_path: str = "",
) -> dict[str, Any]:
    """Run Path A (`security@` -> Servidora -> Gidora -> Fusion PR -> MicroSec -> Decision Card).

    Quarantines untrusted email text, enforces the server-controlled target
    repository allowlist, validates any supplied upstream URLs against SSRF,
    executes sandbox reproduction + Gidora bug linkage +
    `fusion_run(preset='sovereign')` + `awzeal_microsec` + Ignis gates, and
    stops at a mandatory T2 Decision Card (never auto-deploys to `prod`).
    """
    mod = _import_orchestrator_module()
    try:
        loop = mod.HydraAutonomousTriageLoop(
            state_path=_default_state_path(state_path),
            allowed_repos=_server_allowed_repos(mod),
        )
        return loop.run_triage(
            workspace_id=workspace_id,
            path="security_servidora",
            target_repo=target_repo,
            sender=sender,
            subject=subject,
            body=body,
            source_id=incident_id,
            attachments=_parse_attachments(attachments_csv),
            service_urls={
                "servidora": servidora_url or None,
                "gidora": gidora_url or None,
                "fusion": fusion_url or None,
            },
        )
    except mod.HydraOpsError as exc:
        return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}


def hydra_triage_support_conversation(
    *,
    conversation_id: str,
    sender: str,
    subject: str,
    body: str,
    target_repo: str = "Aitherium/AitherOS",
    workspace_id: str = "default",
    attachments_csv: str = "",
    greetwell_url: str = "",
    sophidora_url: str = "",
    datawell_url: str = "",
    gidora_url: str = "",
    fusion_url: str = "",
    state_path: str = "",
) -> dict[str, Any]:
    """Run Path B (`support@` -> Greetwell -> Sophidora/DataWell KB OR Gidora -> Fusion PR).

    Quarantines untrusted customer messages, checks Sophidora KB / DataWell for
    known issues (drafting a Decision-Card-gated reply), or escalates verified
    bugs into Gidora + `fusion_run(preset='sovereign')` + `awzeal_microsec` +
    Ignis + mandatory T2 Decision Card.
    """
    mod = _import_orchestrator_module()
    try:
        loop = mod.HydraAutonomousTriageLoop(
            state_path=_default_state_path(state_path),
            allowed_repos=_server_allowed_repos(mod),
        )
        return loop.run_triage(
            workspace_id=workspace_id,
            path="support_greetwell",
            target_repo=target_repo,
            sender=sender,
            subject=subject,
            body=body,
            source_id=conversation_id,
            attachments=_parse_attachments(attachments_csv),
            service_urls={
                "greetwell": greetwell_url or None,
                "sophidora": sophidora_url or None,
                "datawell": datawell_url or None,
                "gidora": gidora_url or None,
                "fusion": fusion_url or None,
            },
        )
    except mod.HydraOpsError as exc:
        return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}


def hydra_triage_decide(
    *,
    run_id: str,
    decision_card_id: str,
    decision: str,
    actor: str,
    note: str = "",
    state_path: str = "",
) -> dict[str, Any]:
    """Approve or reject a triage Decision Card gate with SHA-256 receipt sealing.

    Fails closed if `awzeal_microsec != ALLOW`, `ignis_passed != True`, the card
    ID mismatches, or `actor` is missing / non-human.
    """
    mod = _import_orchestrator_module()
    try:
        loop = mod.HydraAutonomousTriageLoop(
            state_path=_default_state_path(state_path),
            allowed_repos=_server_allowed_repos(mod),
        )
        return loop.decide_triage_run(
            run_id,
            decision=decision,
            actor=actor,
            decision_card_id=decision_card_id,
            note=note,
        )
    except mod.HydraOpsError as exc:
        return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}


def hydra_triage_list_runs(
    *,
    workspace_id: str = "default",
    run_id: str = "",
    state_path: str = "",
) -> dict[str, Any]:
    """Read-only listing (or single lookup) of Hydra triage runs and receipt integrity."""
    mod = _import_orchestrator_module()
    try:
        orch = mod.HydraOpsOrchestrator(state_path=_default_state_path(state_path))
        loop = orch.triage_loop(allowed_repos=_server_allowed_repos(mod))
        if str(run_id or "").strip():
            run = loop.get_triage_run(str(run_id).strip())
            if run is None:
                return {"ok": False, "error": f"Triage run {run_id!r} not found"}
            return {"ok": True, "run": run}
        runs = loop.list_triage_runs(workspace_id)
        receipts = orch.list_receipts(workspace_id)
        return {
            "ok": True,
            "workspace_id": workspace_id,
            "count": len(runs),
            "runs": runs,
            "receipts": receipts,
        }
    except mod.HydraOpsError as exc:
        return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}


def hydra_triage_quarantine_check(
    *,
    sender: str,
    subject: str,
    body: str,
    source_channel: str = "security_servidora",
    source_id: str = "",
    attachments_csv: str = "",
) -> dict[str, Any]:
    """Read-only untrusted-input quarantine, prompt-injection scan, and SSRF URL check."""
    mod = _import_orchestrator_module()
    try:
        norm_path = mod.normalize_triage_path(source_channel)
        result = mod.quarantine_untrusted_email(
            sender=sender,
            subject=subject,
            body=body,
            source_channel=norm_path,
            source_id=source_id,
            attachments=_parse_attachments(attachments_csv),
        )
        return {"ok": True, "quarantine": result}
    except mod.HydraOpsError as exc:
        return {"ok": False, "error": str(exc), "error_type": type(exc).__name__}
