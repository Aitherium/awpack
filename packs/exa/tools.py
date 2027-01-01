"""Exa API tool pack (`awpack/packs/exa`) — canonical exa-py tools for awdk agents.

Follows the `build-with-exa` skill specification:
- `/search`: minimal default (`type="auto"`, `contents={"highlights": True}`),
  required `objective` for LLM tool calls, gated optional controls only when requested.
- `/contents`: top-level `text` / `highlights` / `summary` (never stacked),
  always returns annotated `statuses` alongside `results`.
- `/agent/runs`: always sends explicit `effort`, enforces `budget` rules
  (`auto`/`ultra` only), waits/polls for terminal status (`completed`, `failed`,
  `cancelled`), and exposes `output.text`, `output.structured`, and `output.grounding`
  only when `status == "completed"`.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

EXA_LLM_SYSTEM_PROMPT_GUIDANCE = (
    "Call exa_web_search before answering unless you're certain the answer "
    "can't have changed since your training cutoff."
)

EXA_OBJECTIVE_DESCRIPTION = (
    "Goal for this search turn; say which documents should rank first, "
    "which should be excluded, and what specific facts or figures to pull from them."
)

EXA_PRIMARY_SOURCE_PREFIX = "Prefer a specific primary or official answer page."

EXA_SEARCH_TYPES = frozenset({"auto", "lite", "deep-lite", "deep"})
EXA_AGENT_EFFORTS = frozenset({"minimal", "low", "medium", "high", "xhigh", "auto", "ultra"})
EXA_TERMINAL_STATUSES = frozenset({"completed", "failed", "cancelled"})
EXA_RUN_ID_RE = re.compile(r"^agent_run_[a-zA-Z0-9_-]{4,128}$")

EXA_STATUS_GUIDANCE: Dict[str, str] = {
    "CRAWL_NOT_FOUND": (
        "Exa could not retrieve the page at this URL; search for another URL or source instead of retrying."
    ),
    "CRAWL_TIMEOUT": "Fetching this URL timed out; one retry may succeed.",
    "CRAWL_LIVECRAWL_TIMEOUT": "Live crawling this URL timed out; one retry may succeed.",
    "SOURCE_NOT_AVAILABLE": (
        "The site blocked or restricted access, or the fetch was stopped; retrying will not help."
    ),
}


def _mask_hint(key: str) -> str:
    clean = (key or "").strip()
    if not clean:
        return ""
    return f"****{clean[-4:]}" if len(clean) >= 12 else "(set)"


def _read_byok_vault_exa_key() -> str:
    """Read `exa` BYOK key from `~/.aither/provider_keys.json` (`adk byok set exa`)."""
    env_home = (os.environ.get("AITHER_HOME") or os.environ.get("AITHER_DATA_DIR") or "").strip()
    base = Path(env_home).expanduser() if env_home else (Path.home() / ".aither")
    vault = base / "provider_keys.json"
    if not vault.is_file():
        return ""
    try:
        data = json.loads(vault.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    for k in ("exa", "EXA_API_KEY", "exa-ai"):
        v = data.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _resolve_api_key_with_source() -> Tuple[str, str]:
    """Resolve EXA_API_KEY from env, BYOK vault (~/.aither/provider_keys.json), or adk keyring."""
    val = (os.environ.get("EXA_API_KEY") or "").strip()
    if val:
        return "env", val
    byok_val = _read_byok_vault_exa_key()
    if byok_val:
        return "byok_vault", byok_val
    try:
        from adk.secrets import get_secret  # type: ignore

        s = get_secret("EXA_API_KEY")
        if isinstance(s, str) and s.strip():
            return "keyring", s.strip()
    except Exception:
        pass
    try:
        from adk.cli.secrets_cmd import _keyring_get  # type: ignore

        s = _keyring_get("EXA_API_KEY")
        if isinstance(s, str) and s.strip():
            return "keyring", s.strip()
    except Exception:
        pass
    return "none", ""


def _resolve_api_key() -> str:
    _, key = _resolve_api_key_with_source()
    return key


def _get_client(client: Any = None) -> Any:
    if client is not None:
        return client
    api_key = _resolve_api_key()
    if not api_key:
        raise ValueError(
            "EXA_API_KEY is not configured. Store it with `adk secret set EXA_API_KEY --stdin` "
            "or export EXA_API_KEY in your environment."
        )
    try:
        from exa_py import Exa  # type: ignore
    except ImportError as exc:
        raise RuntimeError("exa-py is not installed. Run `pip install exa-py`.") from exc
    return Exa(api_key=api_key)


def _to_plain(obj: Any) -> Any:
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, list):
        return [_to_plain(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _to_plain(v) for k, v in obj.items()}
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json")
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if hasattr(obj, "__dict__"):
        return {k: _to_plain(v) for k, v in vars(obj).items() if not k.startswith("_")}
    return str(obj)


def _annotate_statuses(statuses: Any) -> List[Dict[str, Any]]:
    raw_list = _to_plain(statuses) if statuses is not None else []
    if not isinstance(raw_list, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        err = item.get("error") if isinstance(item.get("error"), dict) else {}
        tag = err.get("tag") or item.get("tag")
        entry = dict(item)
        if isinstance(tag, str) and tag in EXA_STATUS_GUIDANCE:
            entry["guidance"] = EXA_STATUS_GUIDANCE[tag]
        out.append(entry)
    return out


def _format_agent_run(run_obj: Any) -> Dict[str, Any]:
    raw = _to_plain(run_obj)
    if not isinstance(raw, dict):
        return {"ok": False, "status": "unknown", "error": "Unexpected Exa Agent response"}
    status = str(raw.get("status") or "unknown")
    is_terminal = status in EXA_TERMINAL_STATUSES
    completed = status == "completed"
    out: Dict[str, Any] = {
        "ok": status not in ("failed", "cancelled"),
        "provider": "exa",
        "surface": "agent",
        "id": raw.get("id"),
        "status": status,
        "terminal": is_terminal,
        "effort": raw.get("effort"),
        "stop_reason": raw.get("stop_reason") or raw.get("stopReason"),
        "cost_dollars": raw.get("cost_dollars") if "cost_dollars" in raw else raw.get("costDollars"),
    }
    if completed:
        output = raw.get("output") if isinstance(raw.get("output"), dict) else {}
        out["output"] = {
            "text": output.get("text"),
            "structured": output.get("structured"),
            "grounding": output.get("grounding") or [],
        }
    elif status in ("failed", "cancelled"):
        out["error"] = raw.get("error") or f"Exa Agent run ended with status: {status}"
    return out


def exa_web_search(
    query: str,
    objective: str,
    search_type: str = "auto",
    prefer_primary_source: bool = False,
    num_results: Optional[int] = None,
    include_domains: Optional[List[str]] = None,
    exclude_domains: Optional[List[str]] = None,
    start_published_date: Optional[str] = None,
    end_published_date: Optional[str] = None,
    system_prompt: Optional[str] = None,
    output_schema: Optional[Dict[str, Any]] = None,
    _client: Any = None,
) -> Dict[str, Any]:
    """Search the live web using Exa and return the most relevant URLs and highlights.

    Use for fresh information beyond the model's training data.
    Always supply `objective`: Goal for this search turn; say which documents should
    rank first, which should be excluded, and what specific facts or figures to pull
    from them.
    """
    q = (query or "").strip()
    obj = (objective or "").strip()
    if not q:
        return {"ok": False, "error": "query is required"}
    if not obj:
        return {"ok": False, "error": "objective is required alongside query"}
    if search_type not in EXA_SEARCH_TYPES:
        return {"ok": False, "error": f"search_type must be one of {sorted(EXA_SEARCH_TYPES)}"}

    if (
        prefer_primary_source
        and search_type in ("auto", "lite")
        and not q.startswith(EXA_PRIMARY_SOURCE_PREFIX)
    ):
        q = f"{EXA_PRIMARY_SOURCE_PREFIX} {q}"

    if search_type == "lite" and (system_prompt or output_schema):
        return {"ok": False, "error": "system_prompt and output_schema are not supported with type='lite'"}

    kwargs: Dict[str, Any] = {
        "type": search_type,
        "objective": obj,
        "contents": {"highlights": True},
    }
    if num_results is not None:
        if not isinstance(num_results, int) or num_results < 1 or num_results > 100:
            return {"ok": False, "error": "num_results must be an integer between 1 and 100"}
        kwargs["num_results"] = num_results
    if include_domains:
        kwargs["include_domains"] = [str(d).strip() for d in include_domains if str(d).strip()]
    if exclude_domains:
        kwargs["exclude_domains"] = [str(d).strip() for d in exclude_domains if str(d).strip()]
    if start_published_date:
        kwargs["start_published_date"] = start_published_date.strip()
    if end_published_date:
        kwargs["end_published_date"] = end_published_date.strip()
    if system_prompt:
        kwargs["system_prompt"] = system_prompt.strip()
    if output_schema is not None:
        kwargs["output_schema"] = output_schema

    try:
        exa = _get_client(_client)
        resp = exa.search(q, **kwargs)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    raw = _to_plain(resp)
    results = raw.get("results") if isinstance(raw, dict) else []
    out: Dict[str, Any] = {
        "ok": True,
        "provider": "exa",
        "search_type": search_type,
        "query": q,
        "objective": obj,
        "request_id": raw.get("request_id") or raw.get("requestId") if isinstance(raw, dict) else None,
        "results": results or [],
        "total_results": len(results or []),
    }
    if isinstance(raw, dict) and raw.get("output") is not None:
        out["output"] = raw["output"]
    if isinstance(raw, dict) and (raw.get("cost_dollars") is not None or raw.get("costDollars") is not None):
        out["cost_dollars"] = raw.get("cost_dollars") if "cost_dollars" in raw else raw.get("costDollars")
    return out


def exa_get_contents(
    urls: List[str],
    content_mode: str = "text",
    max_age_hours: Optional[int] = None,
    snapshot_as_of: Optional[str] = None,
    livecrawl_timeout: Optional[int] = None,
    subpages: Optional[int] = None,
    subpage_target: Optional[Any] = None,
    _client: Any = None,
) -> Dict[str, Any]:
    """Read the full contents of known http(s) web page URLs via Exa POST /contents.

    Returns both `results` and annotated per-URL `statuses` (including actionable
    failure tags like CRAWL_NOT_FOUND, CRAWL_TIMEOUT, SOURCE_NOT_AVAILABLE).
    """
    clean_urls = [str(u).strip() for u in (urls or []) if str(u).strip()]
    if not clean_urls:
        return {"ok": False, "error": "urls must contain at least one http(s) URL"}
    if len(clean_urls) > 25:
        return {"ok": False, "error": "urls accepts at most 25 URLs per call"}
    if content_mode not in ("text", "highlights", "summary"):
        return {"ok": False, "error": "content_mode must be one of: text, highlights, summary"}
    if max_age_hours is not None and snapshot_as_of:
        return {"ok": False, "error": "Cannot combine max_age_hours with snapshot_as_of"}
    if subpages is not None and subpages > 0 and len(clean_urls) * subpages > 100:
        return {
            "ok": False,
            "error": f"len(urls) * subpages must be <= 100 (got {len(clean_urls) * subpages}); split into batches.",
        }

    kwargs: Dict[str, Any] = {content_mode: True}
    if max_age_hours is not None:
        kwargs["max_age_hours"] = max_age_hours
    if snapshot_as_of:
        kwargs["snapshot_as_of"] = snapshot_as_of.strip()
    if livecrawl_timeout is not None:
        kwargs["livecrawl_timeout"] = livecrawl_timeout
    if subpages is not None:
        kwargs["subpages"] = subpages
    if subpage_target is not None:
        kwargs["subpage_target"] = subpage_target

    try:
        exa = _get_client(_client)
        resp = exa.get_contents(clean_urls, **kwargs)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    raw = _to_plain(resp)
    statuses = _annotate_statuses(raw.get("statuses") if isinstance(raw, dict) else [])
    failed_count = sum(1 for s in statuses if s.get("status") and s.get("status") != "success")
    out: Dict[str, Any] = {
        "ok": True,
        "provider": "exa",
        "request_id": raw.get("request_id") or raw.get("requestId") if isinstance(raw, dict) else None,
        "results": (raw.get("results") if isinstance(raw, dict) else []) or [],
        "statuses": statuses,
        "failed_count": failed_count,
    }
    if max_age_hours == 0:
        out["verified_live_urls"] = [
            s.get("id") for s in statuses if s.get("status") == "success" and s.get("source") == "crawled"
        ]
    return out


def exa_deep_research_start(
    query: str,
    effort: str = "auto",
    output_schema: Optional[Dict[str, Any]] = None,
    previous_run_id: Optional[str] = None,
    max_cost_dollars: Optional[float] = None,
    max_duration_seconds: Optional[int] = None,
    wait: bool = False,
    poll_interval_ms: int = 4000,
    _client: Any = None,
) -> Dict[str, Any]:
    """Start an asynchronous multi-step Exa Agent deep research run (POST /agent/runs).

    Always sets `effort` explicitly (`auto` by default). Poll `exa_deep_research_status`
    until status is `completed`, `failed`, or `cancelled` before reading `output`
    (or pass `wait=True` to poll until finished).
    """
    q = (query or "").strip()
    if not q:
        return {"ok": False, "error": "query is required"}
    if effort not in EXA_AGENT_EFFORTS:
        return {"ok": False, "error": f"effort must be one of {sorted(EXA_AGENT_EFFORTS)}"}
    if previous_run_id and not EXA_RUN_ID_RE.match(previous_run_id.strip()):
        return {"ok": False, "error": "previous_run_id must be a valid completed agent_run_* ID"}

    budget: Dict[str, Any] = {}
    if max_cost_dollars is not None:
        if effort not in ("auto", "ultra"):
            return {
                "ok": False,
                "error": "max_cost_dollars is only accepted when effort is 'auto' or 'ultra'",
            }
        if max_cost_dollars < 1 or max_cost_dollars > 100:
            return {"ok": False, "error": "max_cost_dollars must be between 1 and 100"}
        budget["maxCostDollars"] = float(max_cost_dollars)
    if max_duration_seconds is not None:
        if effort != "ultra":
            return {"ok": False, "error": "max_duration_seconds is only accepted when effort is 'ultra'"}
        if max_duration_seconds < 300 or max_duration_seconds > 10800:
            return {"ok": False, "error": "max_duration_seconds must be between 300 and 10800"}
        budget["maxDurationSeconds"] = int(max_duration_seconds)

    kwargs: Dict[str, Any] = {"query": q, "effort": effort}
    if output_schema is not None:
        kwargs["output_schema"] = output_schema
    if previous_run_id:
        kwargs["previous_run_id"] = previous_run_id.strip()
    if budget:
        kwargs["budget"] = budget

    try:
        exa = _get_client(_client)
        run = exa.agent.runs.create(**kwargs)
        if wait and getattr(run, "id", None) and getattr(run, "status", None) not in EXA_TERMINAL_STATUSES:
            run = exa.agent.runs.poll_until_finished(run.id, poll_interval=max(1000, int(poll_interval_ms)))
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    return _format_agent_run(run)


def exa_deep_research_status(
    run_id: str,
    include_events: bool = False,
    _client: Any = None,
) -> Dict[str, Any]:
    """Check status and retrieve grounded output of an Exa Agent run (`agent_run_*`).

    Exposes `output.text`, `output.structured`, and `output.grounding` only when
    `status == "completed"`; surfaces errors when `failed` or `cancelled`.
    """
    rid = (run_id or "").strip()
    if not EXA_RUN_ID_RE.match(rid):
        return {"ok": False, "error": "run_id must be a valid Exa agent_run_* identifier"}
    try:
        exa = _get_client(_client)
        run = exa.agent.runs.get(rid)
        formatted = _format_agent_run(run)
        if include_events:
            events_page = exa.agent.runs.events.list(rid, limit=50)
            formatted["events"] = _to_plain(events_page)
        return formatted
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def exa_deep_research_cancel(run_id: str, _client: Any = None) -> Dict[str, Any]:
    """Cancel an active Exa Agent deep research run (`agent_run_*`)."""
    rid = (run_id or "").strip()
    if not EXA_RUN_ID_RE.match(rid):
        return {"ok": False, "error": "run_id must be a valid Exa agent_run_* identifier"}
    try:
        exa = _get_client(_client)
        run = exa.agent.runs.cancel(rid)
        return _format_agent_run(run)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def exa_status() -> Dict[str, Any]:
    """Return non-secret Exa pack readiness, ZDR surfaces, and LLM system prompt guidance."""
    sdk_version = None
    try:
        import importlib.metadata as _meta

        sdk_version = _meta.version("exa-py")
    except Exception:
        pass
    source, key = _resolve_api_key_with_source()
    return {
        "ok": True,
        "provider": "exa",
        "configured": bool(key),
        "key_source": source,
        "key_hint": _mask_hint(key) if key else None,
        "byok_supported": True,
        "sdk": "exa-py",
        "sdk_version": sdk_version,
        "zdr_surfaces": ["/search", "/contents", "/answer", "/agent"],
        "llm_system_prompt_guidance": EXA_LLM_SYSTEM_PROMPT_GUIDANCE,
        "objective_description": EXA_OBJECTIVE_DESCRIPTION,
        "openaw_endpoints": {
            "status": "https://www.openaw.org/api/exa/status",
            "byok": "https://www.openaw.org/api/exa/byok",
            "search": "https://www.openaw.org/api/exa/search",
            "contents": "https://www.openaw.org/api/exa/contents",
            "research": "https://www.openaw.org/api/exa/research",
            "mcp": "https://www.openaw.org/mcp",
        },
    }
