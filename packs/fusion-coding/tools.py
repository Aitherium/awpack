"""First-party Fusion Coding tool pack backed by AitherOS Fusion (:8150/v1/fusion/*).

Exposes seven agent-callable async tools:
  - fusion_coding_run           -> POST /v1/fusion/run (mode="code_edit")
  - fusion_coding_policy        -> GET/PUT /v1/fusion/policy & GET /v1/fusion/presets
  - fusion_coding_usage         -> GET /v1/fusion/usage
  - fusion_coding_deliver       -> openaw_business_pipeline (zeroauthy -> SalesCompel -> openaw)
  - fusion_coding_awzeal_status -> probe live awzeal lanes (:8126/:8124/:8131) & Router (:8150)
  - fusion_coding_autoscale     -> GET/POST /v1/fusion/autoscale
  - fusion_coding_subworld      -> POST /v1/fusion/subworld/provision
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional, Union

import httpx

logger = logging.getLogger("awpack.fusion_coding")

DEFAULT_FUSION_BASE_URL = "https://127.0.0.1:8150"
VALID_PRESETS = ("sovereign", "balanced", "max")


def _fusion_base_url() -> str:
    raw = (
        os.environ.get("AITHER_FUSION_URL")
        or os.environ.get("AWROUTER_URL")
        or os.environ.get("AITHER_ROUTER_URL")
        or DEFAULT_FUSION_BASE_URL
    ).strip()
    return raw.rstrip("/")


def _resolve_ca_bundle() -> Optional[str]:
    """Return the first existing internal CA bundle path, or None to use system trust."""
    candidates: list[str] = []
    for env_key in ("AITHER_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            candidates.append(val)
    lib_dir = (os.environ.get("AITHER_LIBRARY") or "").strip()
    if lib_dir:
        candidates.extend(
            [
                os.path.join(lib_dir, "Data", "tls", "combined-ca-bundle.pem"),
                os.path.join(lib_dir, "Data", "tls", "ca-chain.pem"),
            ]
        )
    candidates.extend(
        [
            "/app/AitherOS/Library/Data/tls/combined-ca-bundle.pem",
            "/app/AitherOS/Library/Data/tls/ca-chain.pem",
            "/var/mnt/e/AitherOS-Data/Library/Data/tls/combined-ca-bundle.pem",
            "/var/mnt/c/AitherOS-Data/Library/Data/tls/combined-ca-bundle.pem",
            "/mnt/c/AitherOS-Data/Library/Data/tls/ca-chain.pem",
        ]
    )
    for cand in candidates:
        try:
            if cand and Path(cand).is_file():
                return cand
        except OSError:
            continue
    return None


def _headers(tenant_id: str, workspace_id: str) -> Dict[str, str]:
    return {
        "Content-Type": "application/json",
        "X-Aither-Tenant": (tenant_id or "tnt_default").strip() or "tnt_default",
        "X-Aither-Workspace": (workspace_id or "ws_default").strip() or "ws_default",
    }


def _client_verify(url: str) -> Union[str, bool]:
    """Always verify TLS (trusting internal CA bundle when present, never False)."""
    if url.lower().startswith("https://"):
        return _resolve_ca_bundle() or True
    return True


async def _request_json(
    method: str,
    path: str,
    *,
    tenant_id: str = "tnt_default",
    workspace_id: str = "ws_default",
    json_body: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    timeout_s: float = 30.0,
) -> Dict[str, Any]:
    base = _fusion_base_url()
    url = f"{base}{path}"
    hdrs = _headers(tenant_id, workspace_id)
    async with httpx.AsyncClient(verify=_client_verify(url), timeout=timeout_s) as client:
        resp = await client.request(
            method,
            url,
            headers=hdrs,
            json=json_body,
            params=params,
        )
        resp.raise_for_status()
        return resp.json()


async def fusion_coding_run(
    task: str,
    workspace_dir: str = "",
    preset: str = "",
    tenant_id: str = "tnt_default",
    workspace_id: str = "ws_default",
    enable_neurons: bool = True,
    enable_mcts_checkpoints: bool = True,
) -> str:
    """Execute a multi-tier AitherOS Fusion coding task via POST /v1/fusion/run (mode='code_edit').

    Dispatches the coding task to the live AitherOS Fusion router with Platform
    Neurons pre-flight recall, MCTS best-patch checkpoint preservation, and
    Ignis verification. If `preset` ('sovereign', 'balanced', or 'max') is
    specified, updates the tenant/workspace policy first via PUT /v1/fusion/policy.

    Args:
        task: Coding/engineering task prompt to execute.
        workspace_dir: Local repository or workspace directory (defaults to cwd).
        preset: Optional Fusion preset ('sovereign', 'balanced', or 'max').
        tenant_id: Tenant identifier (default 'tnt_default').
        workspace_id: Workspace identifier (default 'ws_default').
        enable_neurons: Fire Platform Neurons pre-flight for recall hints (default True).
        enable_mcts_checkpoints: Preserve best_demiurge.patch MCTS checkpoints (default True).
    """
    clean_task = (task or "").strip()
    if not clean_task:
        return json.dumps({"ok": False, "error": "task is required"})

    ws_dir = (workspace_dir or "").strip() or os.getcwd()
    tid = (tenant_id or "tnt_default").strip() or "tnt_default"
    wid = (workspace_id or "ws_default").strip() or "ws_default"
    clean_preset = (preset or "").strip().lower()

    try:
        if clean_preset:
            if clean_preset not in VALID_PRESETS:
                return json.dumps({
                    "ok": False,
                    "error": f"Invalid preset {clean_preset!r}; choose from {', '.join(VALID_PRESETS)}",
                })
            await _request_json(
                "PUT",
                "/v1/fusion/policy",
                tenant_id=tid,
                workspace_id=wid,
                json_body={
                    "preset": clean_preset,
                    "tenant_id": tid,
                    "workspace_id": wid,
                    "apply_preset_defaults": True,
                },
                timeout_s=15.0,
            )

        payload = {
            "task": clean_task,
            "workspace_dir": ws_dir,
            "mode": "code_edit",
            "surface": "pack:fusion-coding",
            "tenant_id": tid,
            "workspace_id": wid,
            "enable_neurons": bool(enable_neurons),
            "enable_mcts_checkpoints": bool(enable_mcts_checkpoints),
        }
        data = await _request_json(
            "POST",
            "/v1/fusion/run",
            tenant_id=tid,
            workspace_id=wid,
            json_body=payload,
            timeout_s=900.0,
        )
        return json.dumps(data)
    except Exception as exc:  # noqa: BLE001
        logger.warning("fusion_coding_run failed: %s", exc)
        return json.dumps({
            "ok": False,
            "error": str(exc),
            "endpoint": f"{_fusion_base_url()}/v1/fusion/run",
        })


async def fusion_coding_policy(
    preset: str = "",
    tenant_id: str = "tnt_default",
    workspace_id: str = "ws_default",
) -> str:
    """Get or update the tenant's AitherOS Fusion routing policy and list available presets.

    When `preset` is empty, calls GET /v1/fusion/policy and GET /v1/fusion/presets.
    When `preset` is provided ('sovereign', 'balanced', or 'max'), updates the
    policy via PUT /v1/fusion/policy and returns the updated policy alongside presets.

    Args:
        preset: Optional preset to activate ('sovereign', 'balanced', 'max'), or empty to read.
        tenant_id: Tenant identifier (default 'tnt_default').
        workspace_id: Workspace identifier (default 'ws_default').
    """
    tid = (tenant_id or "tnt_default").strip() or "tnt_default"
    wid = (workspace_id or "ws_default").strip() or "ws_default"
    clean_preset = (preset or "").strip().lower()

    if clean_preset and clean_preset not in VALID_PRESETS:
        return json.dumps({
            "ok": False,
            "error": f"Invalid preset {clean_preset!r}; choose from {', '.join(VALID_PRESETS)}",
        })

    try:
        presets_data = await _request_json(
            "GET",
            "/v1/fusion/presets",
            tenant_id=tid,
            workspace_id=wid,
            timeout_s=15.0,
        )
        if clean_preset:
            pol_data = await _request_json(
                "PUT",
                "/v1/fusion/policy",
                tenant_id=tid,
                workspace_id=wid,
                json_body={
                    "preset": clean_preset,
                    "tenant_id": tid,
                    "workspace_id": wid,
                    "apply_preset_defaults": True,
                },
                timeout_s=15.0,
            )
            action = "updated"
        else:
            pol_data = await _request_json(
                "GET",
                "/v1/fusion/policy",
                tenant_id=tid,
                workspace_id=wid,
                params={"tenant_id": tid, "workspace_id": wid},
                timeout_s=15.0,
            )
            action = "get"

        return json.dumps({
            "ok": True,
            "action": action,
            "policy": pol_data.get("policy", pol_data),
            "presets": presets_data.get("presets", []),
            "benchmarks": presets_data.get("benchmarks", {}),
        })
    except Exception as exc:  # noqa: BLE001
        logger.warning("fusion_coding_policy failed: %s", exc)
        return json.dumps({
            "ok": False,
            "error": str(exc),
            "endpoint": f"{_fusion_base_url()}/v1/fusion/policy",
        })


async def fusion_coding_usage(
    tenant_id: str = "tnt_default",
    workspace_id: str = "ws_default",
) -> str:
    """Query live AitherOS Fusion token counts, USD spend, daily remaining cap, and savings.

    Calls GET /v1/fusion/usage for the given tenant and workspace.

    Args:
        tenant_id: Tenant identifier (default 'tnt_default').
        workspace_id: Workspace identifier (default 'ws_default').
    """
    tid = (tenant_id or "tnt_default").strip() or "tnt_default"
    wid = (workspace_id or "ws_default").strip() or "ws_default"
    try:
        data = await _request_json(
            "GET",
            "/v1/fusion/usage",
            tenant_id=tid,
            workspace_id=wid,
            params={"tenant_id": tid, "workspace_id": wid},
            timeout_s=15.0,
        )
        return json.dumps({"ok": True, **data})
    except Exception as exc:  # noqa: BLE001
        logger.warning("fusion_coding_usage failed: %s", exc)
        return json.dumps({
            "ok": False,
            "error": str(exc),
            "endpoint": f"{_fusion_base_url()}/v1/fusion/usage",
        })


async def fusion_coding_deliver(
    deal_id: str,
    project_slug: str = "",
    task: str = "",
    workspace_dir: str = "",
    preset: str = "",
) -> str:
    """Execute the end-to-end zeroauthy -> SalesCompel -> openaw.org -> Fusion delivery pipeline.

    Delegates to `openaw_business_pipeline` to resolve tenant OIDC identity via
    zeroauthy, ingest the SalesCompel CRM deal into an openaw.org workspace,
    dispatch the coding/ops task through AitherOS Fusion, and sync verified
    delivery receipts, cost telemetry, and stage transitions back to openaw.org
    and SalesCompel.

    Args:
        deal_id: SalesCompel Opportunity / Deal ID to ingest and deliver.
        project_slug: Optional openaw.org project slug.
        task: Optional explicit coding/delivery task prompt.
        workspace_dir: Local workspace directory for Fusion execution (defaults to cwd).
        preset: Optional Fusion preset ('sovereign', 'balanced', or 'max').
    """
    clean_deal = (deal_id or "").strip()
    if not clean_deal:
        return json.dumps({"ok": False, "error": "deal_id is required"})

    ws_dir = (workspace_dir or "").strip() or os.getcwd()
    try:
        from adk.builtin_tools import openaw_business_pipeline

        return await openaw_business_pipeline(
            deal_id=clean_deal,
            project_slug=project_slug,
            task=task,
            workspace_dir=ws_dir,
            preset=preset,
        )
    except ImportError:
        try:
            from lib.orchestration.openaw_business_pipeline import run_openaw_business_pipeline

            res = await run_openaw_business_pipeline(
                deal_id=clean_deal,
                project_slug=project_slug,
                task=task,
                workspace_dir=ws_dir,
                preset=preset,
            )
            if isinstance(res, str):
                return res
            return json.dumps(res if isinstance(res, dict) else {"ok": True, "result": str(res)})
        except Exception as exc:  # noqa: BLE001
            logger.warning("fusion_coding_deliver fallback failed: %s", exc)
            return json.dumps({
                "ok": False,
                "error": f"openaw_business_pipeline unavailable: {exc}",
            })
    except Exception as exc:  # noqa: BLE001
        logger.warning("fusion_coding_deliver failed: %s", exc)
        return json.dumps({"ok": False, "error": str(exc)})


async def fusion_coding_awzeal_status() -> str:
    """Probe live awzeal local inference lanes (:8126 5090, :8124 Spark, :8131 Spark Bonsai)
    and Router (:8150).
    """
    lanes = {}
    for name, url in (
        ("awzeal_5090", "http://127.0.0.1:8126/health"),
        ("awzeal_spark", "http://100.64.0.1:8124/health"),
        ("awzeal_bonsai", "http://100.64.0.1:8131/health"),
    ):
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                r = await client.get(url)
                lanes[name] = (
                    r.json() if r.status_code == 200 else {"status": f"http_{r.status_code}"}
                )
        except Exception as exc:  # noqa: BLE001
            lanes[name] = {"status": "offline", "error": str(exc)[:120]}
    return json.dumps({
        "ok": True,
        "default_runtime": "awzeal",
        "default_model": "aitherzeal-35b",
        "default_gguf": "AitherZeal-35B-v3-PTQ1_0-MoTE-body.gguf",
        "router_url": _fusion_base_url(),
        "lanes": lanes,
    })


async def fusion_coding_autoscale(
    action: str = "status",
    mode: str = "",
    tenant_id: str = "tnt_default",
    workspace_id: str = "ws_default",
) -> str:
    """Inspect or configure Fusion autoscale (Free Self-Hosted $0 vs. Metered Cloud Burst)."""
    tid = (tenant_id or "tnt_default").strip() or "tnt_default"
    wid = (workspace_id or "ws_default").strip() or "ws_default"
    try:
        if (action or "status").strip().lower() == "set" and mode:
            data = await _request_json(
                "POST",
                "/v1/fusion/autoscale",
                tenant_id=tid,
                workspace_id=wid,
                json_body={
                    "tenant_id": tid,
                    "workspace_id": wid,
                    "mode": mode.strip().lower(),
                },
                timeout_s=15.0,
            )
        else:
            data = await _request_json(
                "GET",
                "/v1/fusion/autoscale",
                tenant_id=tid,
                workspace_id=wid,
                params={"tenant_id": tid, "workspace_id": wid},
                timeout_s=15.0,
            )
        return json.dumps({"ok": True, **data})
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"ok": False, "error": str(exc)})


async def fusion_coding_subworld(
    tenant_id: str,
    workspace_id: str,
    owner_email: str,
    preset: str = "sovereign",
) -> str:
    """Provision an isolated multi-tenant Sub-World with policy & signed CapabilityToken."""
    try:
        data = await _request_json(
            "POST",
            "/v1/fusion/subworld/provision",
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            json_body={
                "tenant_id": tenant_id,
                "workspace_id": workspace_id,
                "owner_email": owner_email,
                "preset": preset,
            },
            timeout_s=20.0,
        )
        return json.dumps({"ok": True, **data})
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"ok": False, "error": str(exc)})
