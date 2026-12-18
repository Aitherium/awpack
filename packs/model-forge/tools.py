"""First-party Aither Model Forge tool pack backed by AitherModelForge (:8242).

Exposes seven agent-callable async tools calling ``AITHER_MODELFORGE_URL``
(default ``http://127.0.0.1:8242``):
  - forge_discover          -> POST /api/forge/discover
  - forge_xray              -> POST /api/forge/xray
  - forge_build             -> POST /api/forge/build
  - forge_job_status        -> GET  /api/forge/jobs/{job_id} or GET /api/forge/jobs
  - forge_deploy            -> POST /api/forge/deploy
  - forge_undeploy          -> DELETE /api/forge/deployments/{slug}
  - forge_list_deployments  -> GET  /api/forge/deployments
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from typing import Any, Dict, Optional
from urllib.parse import quote

import httpx

logger = logging.getLogger("awpack.model_forge")

DEFAULT_MODELFORGE_URL = "http://127.0.0.1:8242"
OFFLINE_HINT = "Start aither-modelforge.service on :8242"

DEFAULT_TIMEOUT_S = 30.0
DISCOVER_TIMEOUT_S = 60.0
BUILD_TIMEOUT_S = 60.0
DEPLOY_TIMEOUT_S = 180.0


def _modelforge_base_url() -> str:
    raw = (os.environ.get("AITHER_MODELFORGE_URL") or DEFAULT_MODELFORGE_URL).strip()
    return (raw or DEFAULT_MODELFORGE_URL).rstrip("/")


def _coerce_optional_float(value: Any, field_name: str) -> tuple[Optional[float], Optional[str]]:
    if value is None or value == "":
        return None, None
    try:
        return float(value), None
    except (TypeError, ValueError):
        return None, f"{field_name} must be a number, got {value!r}"


def _coerce_optional_int(value: Any, field_name: str) -> tuple[Optional[int], Optional[str]]:
    if value is None or value == "":
        return None, None
    try:
        return int(value), None
    except (TypeError, ValueError):
        return None, f"{field_name} must be an integer, got {value!r}"


def _safe_json(resp: httpx.Response) -> Any:
    if not resp.content:
        return None
    try:
        return resp.json()
    except ValueError:
        return None


def _sync_request(
    method: str,
    url: str,
    *,
    headers: Dict[str, str],
    json_body: Optional[Dict[str, Any]],
    timeout_s: float,
) -> httpx.Response:
    with httpx.Client(timeout=timeout_s) as client:
        return client.request(method, url, headers=headers, json=json_body)


async def _request_json(
    method: str,
    path: str,
    *,
    json_body: Optional[Dict[str, Any]] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    base = _modelforge_base_url()
    url = f"{base}{path}"
    headers = {"Accept": "application/json"}
    if json_body is not None:
        headers["Content-Type"] = "application/json"

    try:
        if sys.version_info >= (3, 14):
            resp = await asyncio.to_thread(
                _sync_request,
                method,
                url,
                headers=headers,
                json_body=json_body,
                timeout_s=timeout_s,
            )
        else:
            async with httpx.AsyncClient(timeout=timeout_s) as client:
                resp = await client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                )
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        logger.warning("model-forge %s %s unreachable: %s", method, path, exc)
        return {
            "ok": False,
            "error": f"Cannot reach AitherModelForge at {url}: {exc or type(exc).__name__}",
            "hint": OFFLINE_HINT,
            "endpoint": url,
        }
    except httpx.TimeoutException as exc:
        logger.warning("model-forge %s %s timed out: %s", method, path, exc)
        return {
            "ok": False,
            "error": f"Timed out after {timeout_s}s calling {method} {url}",
            "hint": OFFLINE_HINT,
            "endpoint": url,
        }
    except httpx.RequestError as exc:
        logger.warning("model-forge %s %s request error: %s", method, path, exc)
        return {
            "ok": False,
            "error": f"HTTP request error calling {method} {url}: {exc or type(exc).__name__}",
            "hint": OFFLINE_HINT,
            "endpoint": url,
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("model-forge %s %s unexpected error: %s", method, path, exc)
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__,
            "hint": OFFLINE_HINT,
            "endpoint": url,
        }

    parsed = _safe_json(resp)

    if resp.is_success:
        if parsed is None:
            if resp.status_code == 204 or not resp.content:
                return {"ok": True, "status_code": resp.status_code}
            return {
                "ok": False,
                "error": f"AitherModelForge returned non-JSON response (HTTP {resp.status_code})",
                "status_code": resp.status_code,
                "endpoint": url,
            }
        if isinstance(parsed, dict):
            if "ok" not in parsed:
                return {"ok": True, **parsed}
            return parsed
        return {"ok": True, "data": parsed}

    error_detail = ""
    extra: Dict[str, Any] = {}
    if isinstance(parsed, dict):
        extra = dict(parsed)
        error_detail = str(
            parsed.get("error")
            or parsed.get("detail")
            or parsed.get("message")
            or ""
        ).strip()
    if not error_detail:
        snippet = (resp.text or "").strip()[:400]
        error_detail = snippet or f"HTTP {resp.status_code}"

    result: Dict[str, Any] = {
        **extra,
        "ok": False,
        "status_code": resp.status_code,
        "error": f"AitherModelForge HTTP {resp.status_code}: {error_detail}",
        "endpoint": url,
    }
    if resp.status_code in (502, 503, 504):
        result.setdefault("hint", OFFLINE_HINT)
    return result


async def forge_discover(
    query: str,
    max_vram_gb: Optional[float] = None,
    lane: str = "sovereign_local",
    limit: int = 5,
) -> str:
    """Discover Hugging Face open-weight models with AitherModelForge license gating and hardware/cost quotes.

    Calls POST /api/forge/discover on AitherModelForge (:8242). Accepts a plain-English
    capability query or Hugging Face repo search term, checks fail-closed license rules
    for the target lane, and returns PTQ1_0 / MixedV3-Hadamard footprint and hardware fit.

    Args:
        query: Search query or model family/purpose (e.g. "qwen 4b" or "fast 14B SQL").
        max_vram_gb: Optional maximum GPU VRAM budget in GiB to filter candidates.
        lane: Target deployment lane — "sovereign_local" (default) or "hosted_maas".
        limit: Maximum number of candidate models to return (default 5).

    Returns:
        JSON string with discovered candidates, license verdicts, hardware fit, and cost quotes.
    """
    clean_query = (query or "").strip()
    if not clean_query:
        return json.dumps({"ok": False, "error": "query is required"})

    vram_val, vram_err = _coerce_optional_float(max_vram_gb, "max_vram_gb")
    if vram_err:
        return json.dumps({"ok": False, "error": vram_err})

    limit_val, limit_err = _coerce_optional_int(limit, "limit")
    if limit_err or limit_val is None or limit_val < 1:
        return json.dumps({"ok": False, "error": limit_err or "limit must be >= 1"})

    payload: Dict[str, Any] = {
        "query": clean_query,
        "lane": (lane or "sovereign_local").strip() or "sovereign_local",
        "limit": limit_val,
    }
    if vram_val is not None:
        payload["max_vram_gb"] = vram_val

    data = await _request_json(
        "POST",
        "/api/forge/discover",
        json_body=payload,
        timeout_s=DISCOVER_TIMEOUT_S,
    )
    return json.dumps(data)


async def forge_xray(
    repo_id: str,
    lane: str = "sovereign_local",
) -> str:
    """Run zero-download Hugging Face config.json and GGUF HTTP-Range header X-Ray on a model repo.

    Calls POST /api/forge/xray on AitherModelForge (:8242). Inspects architecture,
    H_128 multiple-of-128 Hadamard alignment, license verdict for the target lane,
    VRAM estimates, hardware targets, and cost/credit quote without downloading weights.

    Args:
        repo_id: Hugging Face repository ID (e.g. "Aitherium/AitherGale-95B-PTQ1_0").
        lane: Target lane for fail-closed license evaluation ("sovereign_local" or "hosted_maas").

    Returns:
        JSON string with X-Ray metadata, H_128 check, license verdict, and hardware/cost quote.
    """
    clean_repo = (repo_id or "").strip()
    if not clean_repo:
        return json.dumps({"ok": False, "error": "repo_id is required"})

    payload = {
        "repo_id": clean_repo,
        "lane": (lane or "sovereign_local").strip() or "sovereign_local",
    }
    data = await _request_json(
        "POST",
        "/api/forge/xray",
        json_body=payload,
        timeout_s=DISCOVER_TIMEOUT_S,
    )
    return json.dumps(data)


async def forge_build(
    repo_id: str,
    profile: str = "mixed_v3_hadamard",
    slug: Optional[str] = None,
    audio_graft: bool = False,
    lora_dataset_path: Optional[str] = None,
    lora_source: str = "none",
    compute_lane: str = "auto",
    target_lane: str = "sovereign_local",
    auto_deploy: bool = True,
    publish_hf: bool = False,
    decision_card_id: Optional[str] = None,
) -> str:
    """Launch an Aither Model Forge compression, audio-graft, and/or LoRA build job.

    Calls POST /api/forge/build on AitherModelForge (:8242). Enforces fail-closed
    license gating and awdesk Decision Card approval before cloud GPU burst spend.

    Args:
        repo_id: Hugging Face repository ID to build from.
        profile: Quantization profile — "mixed_v3_hadamard" (default), "ptq1_0", "both", or "none".
        slug: Optional deployment slug override (auto-derived when omitted).
        audio_graft: Enable native Whisper-Small audio encoder grafting (default False).
        lora_dataset_path: Optional path to JSONL dataset or awm cartridge for LoRA post-training.
        lora_source: LoRA data source — "none" (default), "jsonl", or "cartridge_awm".
        compute_lane: Compute execution lane — "auto" (default), "local", or "aws_burst".
        target_lane: Target serving lane — "sovereign_local" (default) or "hosted_maas".
        auto_deploy: Automatically deploy the forged GGUF on completion (default True).
        publish_hf: Optionally publish the forged artifact to Hugging Face (default False).
        decision_card_id: Approved awdesk Decision Card ID required for paid aws_burst builds.

    Returns:
        JSON string with job metadata, awaiting_approval Decision Card info, or structured error.
    """
    clean_repo = (repo_id or "").strip()
    if not clean_repo:
        return json.dumps({"ok": False, "error": "repo_id is required"})

    payload: Dict[str, Any] = {
        "repo_id": clean_repo,
        "profile": (profile or "mixed_v3_hadamard").strip() or "mixed_v3_hadamard",
        "audio_graft": bool(audio_graft),
        "lora_source": (lora_source or "none").strip() or "none",
        "compute_lane": (compute_lane or "auto").strip() or "auto",
        "target_lane": (target_lane or "sovereign_local").strip() or "sovereign_local",
        "auto_deploy": bool(auto_deploy),
        "publish_hf": bool(publish_hf),
    }
    if slug is not None and str(slug).strip():
        payload["slug"] = str(slug).strip()
    if lora_dataset_path is not None and str(lora_dataset_path).strip():
        payload["lora_dataset_path"] = str(lora_dataset_path).strip()
    if decision_card_id is not None and str(decision_card_id).strip():
        payload["decision_card_id"] = str(decision_card_id).strip()

    data = await _request_json(
        "POST",
        "/api/forge/build",
        json_body=payload,
        timeout_s=BUILD_TIMEOUT_S,
    )
    return json.dumps(data)


async def forge_job_status(
    job_id: Optional[str] = None,
) -> str:
    """Query status, progress, logs, and artifacts for Aither Model Forge build jobs.

    Calls GET /api/forge/jobs/{job_id} when ``job_id`` is provided, or
    GET /api/forge/jobs to list all tracked jobs.

    Args:
        job_id: Optional build job identifier. Omit to list all jobs.

    Returns:
        JSON string with job details or the list of tracked forge jobs.
    """
    clean_id = (str(job_id) if job_id is not None else "").strip()
    path = f"/api/forge/jobs/{quote(clean_id, safe='')}" if clean_id else "/api/forge/jobs"
    data = await _request_json("GET", path, timeout_s=DEFAULT_TIMEOUT_S)
    return json.dumps(data)


async def forge_deploy(
    slug: str,
    gguf_path: str,
    mmproj_path: Optional[str] = None,
    audio_proj_path: Optional[str] = None,
    whisper_gguf_path: Optional[str] = None,
    lora_path: Optional[str] = None,
    port: Optional[int] = None,
    lane: str = "sovereign_local",
    register_router: bool = True,
) -> str:
    """Deploy a forged GGUF model on a managed awzeal-d endpoint and register with MicroScheduler.

    Calls POST /api/forge/deploy on AitherModelForge (:8242). Verifies the GGUF artifact
    and SHA-256, spawns a managed awzeal-d subprocess, runs a smoke probe, and optionally
    registers ``forge/<slug>`` with AitherMicroScheduler (:8150).

    Args:
        slug: Unique deployment slug (exposed as model_id "forge/<slug>").
        gguf_path: Absolute path to the forged GGUF weights file.
        mmproj_path: Optional path to multimodal vision projector GGUF.
        audio_proj_path: Optional path to grafted audio projector weights.
        whisper_gguf_path: Optional path to Whisper audio encoder GGUF.
        lora_path: Optional path to LoRA adapter file.
        port: Optional explicit loopback port (allocated automatically from pool when omitted).
        lane: Serving lane — "sovereign_local" (default) or "hosted_maas".
        register_router: Register the live endpoint with AitherMicroScheduler (default True).

    Returns:
        JSON string with deployment receipt, port, SHA-256, smoke tok/s, and OpenAI URL.
    """
    clean_slug = (slug or "").strip()
    if not clean_slug:
        return json.dumps({"ok": False, "error": "slug is required"})
    clean_gguf = (gguf_path or "").strip()
    if not clean_gguf:
        return json.dumps({"ok": False, "error": "gguf_path is required"})

    port_val, port_err = _coerce_optional_int(port, "port")
    if port_err:
        return json.dumps({"ok": False, "error": port_err})

    payload: Dict[str, Any] = {
        "slug": clean_slug,
        "gguf_path": clean_gguf,
        "lane": (lane or "sovereign_local").strip() or "sovereign_local",
        "register_router": bool(register_router),
    }
    if mmproj_path is not None and str(mmproj_path).strip():
        payload["mmproj_path"] = str(mmproj_path).strip()
    if audio_proj_path is not None and str(audio_proj_path).strip():
        payload["audio_proj_path"] = str(audio_proj_path).strip()
    if whisper_gguf_path is not None and str(whisper_gguf_path).strip():
        payload["whisper_gguf_path"] = str(whisper_gguf_path).strip()
    if lora_path is not None and str(lora_path).strip():
        payload["lora_path"] = str(lora_path).strip()
    if port_val is not None:
        payload["port"] = port_val

    data = await _request_json(
        "POST",
        "/api/forge/deploy",
        json_body=payload,
        timeout_s=DEPLOY_TIMEOUT_S,
    )
    return json.dumps(data)


async def forge_undeploy(slug: str) -> str:
    """Stop a managed awzeal-d deployment and unregister it from AitherMicroScheduler.

    Calls DELETE /api/forge/deployments/{slug} on AitherModelForge (:8242).

    Args:
        slug: Deployment slug to stop and remove.

    Returns:
        JSON string confirming removal or structured error details.
    """
    clean_slug = (slug or "").strip()
    if not clean_slug:
        return json.dumps({"ok": False, "error": "slug is required"})

    data = await _request_json(
        "DELETE",
        f"/api/forge/deployments/{quote(clean_slug, safe='')}",
        timeout_s=DEFAULT_TIMEOUT_S,
    )
    return json.dumps(data)


async def forge_list_deployments() -> str:
    """List all active and persisted Aither Model Forge deployments.

    Calls GET /api/forge/deployments on AitherModelForge (:8242).

    Returns:
        JSON string listing deployed forged models, ports, lanes, and health status.
    """
    data = await _request_json(
        "GET",
        "/api/forge/deployments",
        timeout_s=DEFAULT_TIMEOUT_S,
    )
    return json.dumps(data)
