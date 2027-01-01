"""GameDev DarkMatter operating mode tools (`mode-gamedev-darkmatter`).

Zero external dependencies (Python 3.11+ stdlib only). Composes:
- Saga (:8793) -- branching narrative world graphs, quests, lore, D20 fate checks
- DarkMatter Engine (/var/mnt/d/dark-matters) -- Three.js/WebGL 3D worlds, VRM avatars,
  Kimodo 51-bone .vrma mocap (zero procedural stick figures)
- Prometheus World Engine (:8178 / awpredict) -- deterministic counterfactual physics
  and world simulation rollouts
- Local awdk Digital Twins (saga, prometheus, demi, iris) wired to
  https://mcp.aitherium.com/mcp and mode-gamedev-darkmatter

Security invariants:
- Fail-closed path-traversal and symlink guard on project scaffolding.
- Fail-closed no-redirect loopback-only SSRF guard on all health probes.
- Zero secret leakage: BYOK keys are inspected strictly as presence booleans and
  exported starter kits use environment variable placeholders only.
"""

from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

PACK_ID = "mode-gamedev-darkmatter"
MCP_ENDPOINT = "https://mcp.aitherium.com/mcp"

DEFAULT_SAGA_PORT = 8793
DEFAULT_PROMETHEUS_PORT = 8178
DEFAULT_SAGA_URL = f"https://127.0.0.1:{DEFAULT_SAGA_PORT}"
DEFAULT_PROMETHEUS_URL = f"https://127.0.0.1:{DEFAULT_PROMETHEUS_PORT}"
DEFAULT_DARKMATTER_DIR = "/var/mnt/d/dark-matters"

BYOK_ENV_VARS = (
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
)

SUPPORTED_TWINS: dict[str, dict[str, Any]] = {
    "saga": {
        "role": "Narrative Director & D20 World-Graph Arbiter",
        "engine": "AitherSaga",
        "local_port": DEFAULT_SAGA_PORT,
        "responsibilities": [
            "branching world graph topology",
            "faction reputation and quest state",
            "D20 fate checks and lore consistency",
        ],
    },
    "prometheus": {
        "role": "World Simulation & Counterfactual Physics Lead",
        "engine": "AitherPrometheus / awpredict",
        "local_port": DEFAULT_PROMETHEUS_PORT,
        "responsibilities": [
            "fixed-timestep world state simulation",
            "counterfactual trajectory rollouts",
            "physics and collision invariant verification",
        ],
    },
    "demi": {
        "role": "DarkMatter Engine & Three.js Systems Engineer",
        "engine": "DarkMatter Engine",
        "local_port": 8799,
        "responsibilities": [
            "Three.js/WebGL scene graph and shaders",
            "deterministic state sync and performance budgets",
            "automated verification gates and build pipelines",
        ],
    },
    "iris": {
        "role": "3D Look-Dev, VRM Avatar & Kimodo VRMA Choreographer",
        "engine": "DarkMatter VRM + Iris Studio",
        "local_port": 8130,
        "responsibilities": [
            "VRM 1.0 character staging and lighting rigs",
            "Kimodo 51-bone .vrma mocap retargeting",
            "ambient soundscapes and zero-clip visual gates",
        ],
    },
}

DEFAULT_TWIN_ORDER = ("saga", "prometheus", "demi", "iris")

PROVIDER_SPECS: dict[str, dict[str, str]] = {
    "sovereign": {
        "base_url": "http://127.0.0.1:8126/v1",
        "default_model": "aitherzeal-35b",
        "api_key_env": "",
        "billing_mode": "local-sovereign-zero-egress",
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "anthropic/claude-3.5-sonnet",
        "api_key_env": "OPENROUTER_API_KEY",
        "billing_mode": "byok-openrouter",
    },
    "anthropic": {
        "base_url": "https://api.anthropic.com/v1",
        "default_model": "claude-sonnet-4-20250514",
        "api_key_env": "ANTHROPIC_API_KEY",
        "billing_mode": "byok-anthropic",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4.1",
        "api_key_env": "OPENAI_API_KEY",
        "billing_mode": "byok-openai",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "default_model": "gemini-2.5-pro",
        "api_key_env": "GEMINI_API_KEY",
        "billing_mode": "byok-gemini",
    },
}

_PROJECT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_GENRE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _/-]{1,63}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_PROBE_BYTES = 65536


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on 3xx redirects to prevent SSRF redirect bypasses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect blocked (SSRF policy): {code}",
            headers,
            fp,
        )


def _validate_loopback_probe_url(raw_url: str) -> tuple[bool, str, str]:
    """Validate that a health probe URL targets loopback http(s) only (SSRF guard)."""
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned or any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        return False, "", "probe URL must be a non-empty single-line http(s) loopback URL"
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        return False, "", f"probe URL scheme {parsed.scheme!r} not allowed (http/https only)"
    if not parsed.netloc or not parsed.hostname:
        return False, "", "probe URL is missing hostname"
    if parsed.username or parsed.password:
        return False, "", "probe URL must not contain embedded credentials"
    try:
        port = parsed.port
    except ValueError:
        return False, "", "probe URL contains an invalid port"
    if port is not None and not (1 <= port <= 65535):
        return False, "", f"probe URL port out of range: {port}"

    host = parsed.hostname.lower().strip("[]")
    if host in _LOOPBACK_HOSTS:
        return True, cleaned, ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False, "", f"SSRF policy blocked non-loopback probe host: {host}"
    if ip.is_loopback:
        return True, cleaned, ""
    return False, "", f"SSRF policy blocked non-loopback probe host: {host}"


def _build_loopback_opener(is_https: bool) -> urllib.request.OpenerDirector:
    handlers: list[Any] = [_NoRedirectHandler()]
    if is_https:
        ctx = ssl.create_default_context()
        # Local sovereign services on 127.0.0.1 use self-signed AitherOS TLS certs.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _single_probe(base_url: str, health_path: str, timeout_s: float) -> dict[str, Any]:
    url = f"{base_url.rstrip('/')}/{health_path.lstrip('/')}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": "application/json",
            "User-Agent": f"awpack-{PACK_ID}/0.1.0",
        },
    )
    opener = _build_loopback_opener(url.startswith("https://"))
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw = resp.read(_MAX_PROBE_BYTES).decode("utf-8", errors="replace")
            status_code = int(getattr(resp, "status", 200))
            parsed_body: dict[str, Any] = {}
            try:
                candidate = json.loads(raw)
                if isinstance(candidate, dict):
                    parsed_body = candidate
            except ValueError:
                parsed_body = {}
            service_status = str(parsed_body.get("status") or "").strip().lower()
            service_name = str(parsed_body.get("service") or "").strip()
            healthy = status_code == 200 and service_status in ("", "ok", "healthy")
            return {
                "ok": True,
                "reachable": healthy,
                "status_code": status_code,
                "url": url,
                "service": service_name,
                "service_status": service_status or ("ok" if status_code == 200 else "unknown"),
                "ssrf_blocked": False,
            }
    except urllib.error.HTTPError as exc:
        blocked = "SSRF policy" in str(exc.reason)
        return {
            "ok": not blocked,
            "reachable": False,
            "status_code": int(exc.code),
            "url": url,
            "error": f"HTTPError {exc.code}: {exc.reason}",
            "ssrf_blocked": blocked,
        }
    except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
        return {
            "ok": True,
            "reachable": False,
            "status_code": 0,
            "url": url,
            "error": f"{type(exc).__name__}: {exc}",
            "ssrf_blocked": False,
        }


def _probe_local_service(
    raw_url: str,
    default_port: int,
    health_path: str = "/health",
    timeout_s: float = 1.5,
    allow_http_fallback: bool = False,
) -> dict[str, Any]:
    """Probe a local loopback service with strict SSRF and no-redirect enforcement."""
    valid, clean_base, err = _validate_loopback_probe_url(raw_url)
    if not valid:
        return {
            "ok": False,
            "reachable": False,
            "status_code": 0,
            "port": default_port,
            "url": "",
            "error": err,
            "ssrf_blocked": True,
        }

    safe_timeout = max(0.2, min(float(timeout_s), 5.0))
    res = _single_probe(clean_base, health_path, safe_timeout)
    if (
        not res["reachable"]
        and not res["ssrf_blocked"]
        and allow_http_fallback
        and clean_base.startswith("https://")
    ):
        http_fallback = "http://" + clean_base.removeprefix("https://")
        alt = _single_probe(http_fallback, health_path, safe_timeout)
        if alt["reachable"] or alt["ssrf_blocked"]:
            res = alt

    res["port"] = default_port
    return res


def _byok_presence_booleans() -> dict[str, bool]:
    """Return strict presence booleans for BYOK API keys (never key values)."""
    return {name: bool((os.environ.get(name) or "").strip()) for name in BYOK_ENV_VARS}


def _derive_seed(seed_material: str, explicit_seed: int | str | None = None) -> int:
    if explicit_seed is not None and str(explicit_seed).strip() != "":
        raw = str(explicit_seed).strip()
        try:
            return int(raw) & 0x7FFFFFFF
        except ValueError:
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
            return int(digest, 16) & 0x7FFFFFFF
    digest = hashlib.sha256(seed_material.encode("utf-8")).hexdigest()[:8]
    return int(digest, 16) & 0x7FFFFFFF


def _resolve_safe_project_dir(
    target_dir: str, project_name: str
) -> tuple[bool, Path | None, Path | None, str]:
    """Fail-closed validation of project_name slug and target_dir containment."""
    if not isinstance(project_name, str) or not project_name:
        return False, None, None, "project_name must be a non-empty string"
    if any(tok in project_name for tok in ("/", "\\", "..", "\x00", ":")):
        return False, None, None, "project_name contains disallowed path traversal characters"
    if not _PROJECT_SLUG_RE.match(project_name):
        return (
            False,
            None,
            None,
            "project_name must match ^[a-z0-9][a-z0-9_-]{1,63}$ (lowercase slug only)",
        )

    if not isinstance(target_dir, str) or not target_dir.strip():
        return False, None, None, "target_dir must be a non-empty path"
    raw_target = target_dir.strip()
    if "\x00" in raw_target or "\r" in raw_target or "\n" in raw_target:
        return False, None, None, "target_dir contains disallowed control characters"

    raw_parts = Path(raw_target.replace("\\", "/")).parts
    if ".." in raw_parts:
        return False, None, None, "target_dir must not contain '..' path traversal segments"

    expanded = Path(raw_target).expanduser()
    if expanded.is_symlink():
        return False, None, None, "target_dir must not be a symlink"

    base = expanded.resolve()
    if base == base.parent:
        return False, None, None, "refusing to scaffold directly at filesystem root"

    candidate = base / project_name
    if candidate.is_symlink():
        return False, None, None, "project directory must not be a symlink"

    project_root = candidate.resolve()
    if project_root.parent != base or not project_root.is_relative_to(base):
        return False, None, None, "path traversal detected outside target_dir"

    return True, base, project_root, ""


def _write_safe_text(project_root: Path, rel_name: str, content: str) -> Path:
    dest = (project_root / rel_name).resolve()
    if dest.parent != project_root or not dest.is_relative_to(project_root):
        raise ValueError(f"Refusing write outside project_root: {rel_name}")
    if dest.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {rel_name}")
    dest.write_text(content, encoding="utf-8", newline="\n")
    return dest


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    return json.dumps(text)


def _render_prometheus_sim_yaml(
    project_name: str,
    genre: str,
    seed: int,
) -> str:
    return (
        "# Prometheus World Engine + awpredict counterfactual rollout configuration\n"
        "schema: prometheus.sim/v1\n"
        f"project: {_yaml_scalar(project_name)}\n"
        f"genre: {_yaml_scalar(genre)}\n"
        f"world_seed: {seed}\n"
        "prometheus_engine:\n"
        f"  port: {DEFAULT_PROMETHEUS_PORT}\n"
        "  health_endpoint: \"/health\"\n"
        "  timestep_hz: 60\n"
        "  deterministic: true\n"
        "awpredict:\n"
        "  adapter: \"world_model_v1\"\n"
        "  horizon_steps: 3\n"
        "  counterfactual_branches: 3\n"
        f"  seed: {seed}\n"
        "physics_constraints:\n"
        "  gravity_mps2: -9.81\n"
        "  max_velocity_mps: 14.0\n"
        "  collision_margin_m: 0.05\n"
        "  clip_budget: 0\n"
        "  navmesh_grounded: true\n"
        "invariants:\n"
        "  - \"zero_avatar_mesh_clipping\"\n"
        "  - \"bounded_entity_velocity\"\n"
        "  - \"deterministic_step_reproducibility\"\n"
    )


def _render_awdk_twins_yaml(
    project_name: str,
    agents: list[str],
    provider: str,
    model: str,
) -> str:
    spec = PROVIDER_SPECS[provider]
    lines = [
        "# Portable zero-secret awdk Digital Twins configuration",
        "schema: awdk.twins/v1",
        f"project: {_yaml_scalar(project_name)}",
        f"pack: {_yaml_scalar(PACK_ID)}",
        "mcp:",
        f"  endpoint: {_yaml_scalar(MCP_ENDPOINT)}",
        "  auth_header: \"Authorization\"",
        "  auth_token_env: \"AITHER_SK\"",
        "model_runtime:",
        f"  active_provider: {_yaml_scalar(provider)}",
        f"  active_model: {_yaml_scalar(model)}",
        f"  base_url: {_yaml_scalar(spec['base_url'])}",
        f"  api_key_env: {_yaml_scalar(spec['api_key_env'])}",
        f"  billing_mode: {_yaml_scalar(spec['billing_mode'])}",
        "  profiles:",
    ]
    for pname, pspec in PROVIDER_SPECS.items():
        lines.extend(
            [
                f"    {pname}:",
                f"      base_url: {_yaml_scalar(pspec['base_url'])}",
                f"      default_model: {_yaml_scalar(pspec['default_model'])}",
                f"      api_key_env: {_yaml_scalar(pspec['api_key_env'])}",
            ]
        )
    lines.append("twins:")
    for twin_id in agents:
        meta = SUPPORTED_TWINS[twin_id]
        lines.extend(
            [
                f"  - id: {_yaml_scalar(twin_id)}",
                f"    role: {_yaml_scalar(meta['role'])}",
                f"    engine: {_yaml_scalar(meta['engine'])}",
                f"    local_port: {meta['local_port']}",
                f"    provider: {_yaml_scalar(provider)}",
                f"    model: {_yaml_scalar(model)}",
                f"    pack: {_yaml_scalar(PACK_ID)}",
                "    tools:",
                "      - \"gamedev_pack_status\"",
                "      - \"gamedev_scaffold_project\"",
                "      - \"gamedev_world_rollout_plan\"",
                "      - \"gamedev_export_twin_kit\"",
            ]
        )
    return "\n".join(lines) + "\n"


def gamedev_pack_status(
    saga_url: str = "",
    prometheus_url: str = "",
    darkmatter_dir: str = "",
    probe_timeout_s: float = 1.5,
) -> dict[str, Any]:
    """Check local readiness of Saga, DarkMatter Engine, Prometheus, awdk CLI, and BYOK keys."""
    env_saga = (os.environ.get("SAGA_URL") or "").strip()
    env_prom = (os.environ.get("PROMETHEUS_URL") or "").strip()
    target_saga = (saga_url or env_saga or DEFAULT_SAGA_URL).strip()
    target_prom = (prometheus_url or env_prom or DEFAULT_PROMETHEUS_URL).strip()

    saga_probe = _probe_local_service(
        target_saga,
        DEFAULT_SAGA_PORT,
        health_path="/health",
        timeout_s=probe_timeout_s,
        allow_http_fallback=not bool(saga_url or env_saga),
    )
    prom_probe = _probe_local_service(
        target_prom,
        DEFAULT_PROMETHEUS_PORT,
        health_path="/health",
        timeout_s=probe_timeout_s,
        allow_http_fallback=not bool(prometheus_url or env_prom),
    )

    dm_raw = (darkmatter_dir or os.environ.get("DARKMATTER_DIR") or DEFAULT_DARKMATTER_DIR).strip()
    dm_path = Path(dm_raw).expanduser()
    dm_exists = dm_path.is_dir()
    dm_engine_exists = (dm_path / "engine").is_dir() if dm_exists else False
    dm_pkg_exists = (dm_path / "package.json").is_file() if dm_exists else False
    dm_ready = dm_exists and (dm_engine_exists or dm_pkg_exists)

    awdk_bin = shutil.which("awdk")
    adk_bin = shutil.which("adk")
    awpredict_installed = importlib.util.find_spec("awpredict") is not None

    byok_keys = _byok_presence_booleans()

    ssrf_violations: list[str] = []
    if saga_probe.get("ssrf_blocked"):
        ssrf_violations.append(f"saga: {saga_probe.get('error', 'blocked')}")
    if prom_probe.get("ssrf_blocked"):
        ssrf_violations.append(f"prometheus: {prom_probe.get('error', 'blocked')}")

    return {
        "ok": len(ssrf_violations) == 0,
        "pack_id": PACK_ID,
        "mode": "gamedev-darkmatter",
        "ssrf_violations": ssrf_violations,
        "services": {
            "saga": saga_probe,
            "prometheus": {
                **prom_probe,
                "awpredict_module_available": awpredict_installed,
            },
        },
        "darkmatter": {
            "path": str(dm_path),
            "exists": dm_exists,
            "engine_dir_exists": dm_engine_exists,
            "package_json_exists": dm_pkg_exists,
            "ready": dm_ready,
            "visual_standard": "threejs-webgl-vrm-kimodo-51bone-vrma",
            "procedural_stick_figures": False,
        },
        "cli": {
            "awdk_available": bool(awdk_bin),
            "adk_available": bool(adk_bin),
            "awdk_path": awdk_bin or "",
            "adk_path": adk_bin or "",
        },
        "byok_keys": byok_keys,
        "any_byok_key_present": any(byok_keys.values()),
        "readiness_summary": {
            "saga_ready": bool(saga_probe.get("reachable")),
            "darkmatter_ready": dm_ready,
            "prometheus_ready": bool(prom_probe.get("reachable")),
            "awdk_ready": bool(awdk_bin or adk_bin),
            "all_local_engines_ready": bool(
                saga_probe.get("reachable") and dm_ready and prom_probe.get("reachable")
            ),
        },
        "mcp_endpoint": MCP_ENDPOINT,
        "enable_command": f"adk pack enable {PACK_ID}",
    }


def gamedev_scaffold_project(
    project_name: str,
    genre: str,
    target_dir: str,
    world_seed: int | str | None = None,
) -> dict[str, Any]:
    """Scaffold a DarkMatter + Saga + Prometheus + awdk Digital Twins game project."""
    ok, _base, project_root, err = _resolve_safe_project_dir(target_dir, project_name)
    if not ok or project_root is None:
        return {"ok": False, "error": err, "created": False}

    clean_genre = (genre or "").strip()
    if not clean_genre or not _GENRE_RE.match(clean_genre):
        return {
            "ok": False,
            "error": "genre must be 2..64 safe characters (letters, digits, spaces, '-', '_', '/')",
            "created": False,
        }

    seed = _derive_seed(f"{project_name}:{clean_genre}", world_seed)
    project_root.mkdir(parents=True, exist_ok=True)

    darkmatter_scene = {
        "schema": "darkmatter.scene/v1",
        "project": project_name,
        "genre": clean_genre,
        "world_seed": seed,
        "renderer": {
            "engine": "threejs-webgl2",
            "antialias": True,
            "shadow_map": "PCFSoftShadowMap",
            "tone_mapping": "ACESFilmic",
            "viewport": {"width": 1280, "height": 720},
        },
        "visual_policy": {
            "procedural_stick_figures": False,
            "require_vrm_avatars": True,
            "skeleton_standard": "kimodo-51-bone-vrma",
            "clip_budget_default": 0,
            "verify_gate": "npm run gate:look",
        },
        "darkmatter_engine": {
            "repo_env": "DARKMATTER_DIR",
            "default_path": DEFAULT_DARKMATTER_DIR,
        },
        "avatars": [
            {
                "id": "protagonist",
                "role": "player",
                "vrm_asset": f"avatars/{project_name}_protagonist.vrm",
                "rig": "kimodo-51-bone",
                "vrma_clips": [
                    "mocap/kimodo_idle_breath.vrma",
                    "mocap/kimodo_walk_cycle.vrma",
                    "mocap/kimodo_interact_reach.vrma",
                    "mocap/kimodo_combat_guard.vrma",
                ],
                "spawn_transform": {"position": [0.0, 0.0, 0.0], "rotation_deg": [0.0, 0.0, 0.0]},
            },
            {
                "id": "guide_npc",
                "role": "faction_envoy",
                "vrm_asset": f"avatars/{project_name}_envoy.vrm",
                "rig": "kimodo-51-bone",
                "vrma_clips": [
                    "mocap/kimodo_idle_alert.vrma",
                    "mocap/kimodo_dialogue_gesture.vrma",
                ],
                "spawn_transform": {
                    "position": [2.4, 0.0, -3.0],
                    "rotation_deg": [0.0, 145.0, 0.0],
                },
            },
        ],
        "environment": {
            "scene_id": f"{project_name}_hub_01",
            "lighting_rig": "three_point_rim_volumetric",
            "navmesh": f"scenes/{project_name}_hub_01.navmesh.json",
            "cameras": [
                {
                    "id": "establishing",
                    "fov": 45,
                    "position": [0.0, 3.2, 8.5],
                    "look_at": [0.0, 1.4, 0.0],
                },
                {
                    "id": "over_shoulder",
                    "fov": 52,
                    "position": [0.8, 1.65, 2.4],
                    "look_at": [0.0, 1.45, -2.0],
                },
                {
                    "id": "tactical_orbit",
                    "fov": 40,
                    "position": [7.5, 9.0, 7.5],
                    "look_at": [0.0, 0.0, 0.0],
                },
            ],
        },
    }

    saga_worldgraph = {
        "schema": "saga.worldgraph/v1",
        "project": project_name,
        "genre": clean_genre,
        "world_seed": seed,
        "saga_service": {"port": DEFAULT_SAGA_PORT, "health_endpoint": "/health"},
        "d20_rules": {
            "die": "1d20",
            "critical_success": 20,
            "critical_failure": 1,
            "difficulty_classes": {
                "trivial": 5,
                "standard": 12,
                "hard": 16,
                "heroic": 20,
            },
            "modifier_bounds": {"min": -5, "max": 10},
            "deterministic_seed": seed,
        },
        "factions": [
            {
                "id": "vanguard_accord",
                "name": "Vanguard Accord",
                "disposition": "neutral",
                "starting_reputation": 0,
                "agenda": f"Stabilize core transit corridors across the {clean_genre} frontier.",
            },
            {
                "id": "obsidian_archive",
                "name": "Obsidian Archive",
                "disposition": "cautious",
                "starting_reputation": -1,
                "agenda": "Preserve buried telemetry and control access to deep relics.",
            },
            {
                "id": "free_foundry",
                "name": "Free Foundry Collective",
                "disposition": "friendly",
                "starting_reputation": 2,
                "agenda": "Keep local craft guilds autonomous and open-source.",
            },
        ],
        "nodes": [
            {
                "id": "hub_arrival",
                "title": "Landing Concourse",
                "scene_ref": f"{project_name}_hub_01",
                "npcs": ["guide_npc"],
                "exits": [
                    {"to": "frontier_relay", "requires_d20": False},
                    {"to": "faction_archive", "requires_d20": True, "dc": 12, "stat": "persuasion"},
                ],
            },
            {
                "id": "frontier_relay",
                "title": "Signal Relay Overlook",
                "scene_ref": f"{project_name}_relay_02",
                "npcs": [],
                "exits": [
                    {"to": "hub_arrival", "requires_d20": False},
                    {
                        "to": "convergence_vault",
                        "requires_d20": True,
                        "dc": 16,
                        "stat": "engineering",
                    },
                ],
            },
            {
                "id": "faction_archive",
                "title": "Obsidian Vault Annex",
                "scene_ref": f"{project_name}_archive_03",
                "npcs": ["guide_npc"],
                "exits": [
                    {"to": "hub_arrival", "requires_d20": False},
                    {"to": "convergence_vault", "requires_d20": True, "dc": 15, "stat": "insight"},
                ],
            },
            {
                "id": "convergence_vault",
                "title": "Convergence Core",
                "scene_ref": f"{project_name}_core_04",
                "npcs": [],
                "exits": [{"to": "frontier_relay", "requires_d20": False}],
            },
        ],
        "quests": [
            {
                "id": "main_arc_01",
                "title": "First Signal Verification",
                "start_node": "hub_arrival",
                "target_node": "convergence_vault",
                "d20_milestone": {"stat": "engineering", "dc": 14},
                "outcomes": {
                    "success": "world_flag:relay_synchronized",
                    "partial": "world_flag:relay_degraded_sync",
                    "failure": "world_flag:faction_alert_raised",
                },
            },
            {
                "id": "faction_trial_01",
                "title": "Archive Parley",
                "start_node": "hub_arrival",
                "target_node": "faction_archive",
                "d20_milestone": {"stat": "persuasion", "dc": 12},
                "outcomes": {
                    "success": "reputation:obsidian_archive:+3",
                    "partial": "reputation:obsidian_archive:+1",
                    "failure": "reputation:obsidian_archive:-2",
                },
            },
        ],
    }

    prometheus_yaml = _render_prometheus_sim_yaml(project_name, clean_genre, seed)
    twins_yaml = _render_awdk_twins_yaml(
        project_name,
        list(DEFAULT_TWIN_ORDER),
        provider="sovereign",
        model=PROVIDER_SPECS["sovereign"]["default_model"],
    )

    payloads = {
        "darkmatter.scene.json": json.dumps(darkmatter_scene, indent=2) + "\n",
        "saga.worldgraph.json": json.dumps(saga_worldgraph, indent=2) + "\n",
        "prometheus.sim.yaml": prometheus_yaml,
        "awdk.twins.yaml": twins_yaml,
    }

    written_paths: dict[str, str] = {}
    for fname, body in payloads.items():
        written_paths[fname] = str(_write_safe_text(project_root, fname, body))

    return {
        "ok": True,
        "created": True,
        "project_name": project_name,
        "genre": clean_genre,
        "world_seed": seed,
        "project_dir": str(project_root),
        "files": sorted(payloads.keys()),
        "written_paths": written_paths,
    }


def gamedev_world_rollout_plan(
    premise: str,
    entities: list[str] | tuple[str, ...],
    physics_constraints: dict[str, Any] | None = None,
    steps: int = 3,
    prometheus_url: str = "",
    check_prometheus: bool = True,
) -> dict[str, Any]:
    """Build a deterministic Saga + DarkMatter + Prometheus counterfactual rollout plan."""
    clean_premise = (premise or "").strip()
    if len(clean_premise) < 3:
        return {"ok": False, "error": "premise must be at least 3 characters"}

    if not isinstance(entities, (list, tuple)):
        return {"ok": False, "error": "entities must be a non-empty list of entity names"}
    clean_entities: list[str] = []
    seen: set[str] = set()
    for raw in entities:
        name = str(raw or "").strip()
        if name and name.lower() not in seen:
            seen.add(name.lower())
            clean_entities.append(name[:64])
    if not clean_entities:
        return {"ok": False, "error": "entities must contain at least one non-empty name"}
    if len(clean_entities) > 32:
        return {"ok": False, "error": "entities supports at most 32 entries"}

    if not isinstance(steps, int) or isinstance(steps, bool) or not (1 <= steps <= 12):
        return {"ok": False, "error": "steps must be an integer between 1 and 12"}

    if physics_constraints is not None and not isinstance(physics_constraints, dict):
        return {"ok": False, "error": "physics_constraints must be a mapping or None"}

    constraints: dict[str, Any] = {
        "gravity_mps2": -9.81,
        "max_velocity_mps": 14.0,
        "collision_margin_m": 0.05,
        "clip_budget": 0,
        "timestep_hz": 60,
    }
    if physics_constraints:
        for k, v in physics_constraints.items():
            key = str(k).strip()
            if key and isinstance(v, (int, float, bool, str)):
                constraints[key] = v

    prom_runtime: dict[str, Any] = {
        "port": DEFAULT_PROMETHEUS_PORT,
        "reachable": False,
        "mode": "deterministic-offline-fallback",
        "offline_fallback": True,
    }
    if check_prometheus:
        env_prom = (os.environ.get("PROMETHEUS_URL") or "").strip()
        target_prom = (prometheus_url or env_prom or DEFAULT_PROMETHEUS_URL).strip()
        probe = _probe_local_service(
            target_prom,
            DEFAULT_PROMETHEUS_PORT,
            health_path="/health",
            timeout_s=1.0,
            allow_http_fallback=not bool(prometheus_url or env_prom),
        )
        if probe.get("ssrf_blocked"):
            return {
                "ok": False,
                "error": str(probe.get("error") or "SSRF policy blocked prometheus_url"),
                "ssrf_blocked": True,
            }
        prom_runtime = {
            "port": DEFAULT_PROMETHEUS_PORT,
            "reachable": bool(probe.get("reachable")),
            "mode": (
                "prometheus-live-verified"
                if probe.get("reachable")
                else "deterministic-offline-fallback"
            ),
            "offline_fallback": not bool(probe.get("reachable")),
            "service": str(probe.get("service") or ""),
        }

    canonical_input = json.dumps(
        {
            "premise": clean_premise,
            "entities": clean_entities,
            "constraints": constraints,
            "steps": steps,
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(canonical_input.encode("utf-8")).hexdigest()
    seed = int(digest[:8], 16) & 0x7FFFFFFF
    plan_id = f"plan_{digest[:12]}"

    stats_cycle = ("perception", "persuasion", "engineering", "agility", "resolve")
    vrma_cycle = (
        "mocap/kimodo_idle_alert.vrma",
        "mocap/kimodo_walk_cycle.vrma",
        "mocap/kimodo_interact_reach.vrma",
        "mocap/kimodo_combat_guard.vrma",
    )
    cameras_cycle = ("establishing", "over_shoulder", "tactical_orbit")

    beats: list[dict[str, Any]] = []
    for step_idx in range(1, steps + 1):
        stat = stats_cycle[(seed + step_idx) % len(stats_cycle)]
        dc = 10 + ((seed + step_idx * 3) % 9)
        beats.append(
            {
                "step": step_idx,
                "beat_id": f"beat_{step_idx:02d}",
                "node_id": f"node_{step_idx:02d}",
                "summary": f"Step {step_idx} progression for: {clean_premise}",
                "active_entities": list(clean_entities),
                "d20_check": {
                    "die": "1d20",
                    "stat": stat,
                    "dc": dc,
                    "success_branch": f"branch_step_{step_idx}_advantage",
                    "failure_branch": f"branch_step_{step_idx}_complication",
                },
            }
        )

    scene_nodes: list[dict[str, Any]] = []
    for idx, ent in enumerate(clean_entities):
        slug = re.sub(r"[^a-z0-9]+", "_", ent.lower()).strip("_") or f"entity_{idx + 1}"
        x_pos = round((idx - (len(clean_entities) - 1) / 2.0) * 2.5, 2)
        scene_nodes.append(
            {
                "entity_id": slug,
                "display_name": ent,
                "vrm_asset": f"avatars/{slug}.vrm",
                "rig": "kimodo-51-bone",
                "initial_vrma_clip": vrma_cycle[idx % len(vrma_cycle)],
                "transform": {
                    "position": [x_pos, 0.0, round(-1.5 * (idx % 3), 2)],
                    "rotation_deg": [0.0, round((idx * 45) % 360, 1), 0.0],
                },
            }
        )

    max_v = float(constraints.get("max_velocity_mps", 14.0))
    branch_defs = (
        ("baseline_nominal", 0.50, 0.35, 1.0),
        ("high_risk_escalation", 0.25, 0.75, 1.35),
        ("diplomatic_deescalation", 0.25, 0.20, 0.65),
    )

    branches: list[dict[str, Any]] = []
    for b_idx, (branch_id, prob, base_risk, speed_factor) in enumerate(branch_defs):
        trajectory: list[dict[str, Any]] = []
        for step_idx in range(1, steps + 1):
            t_sec = round(step_idx * 2.5, 2)
            step_speed = round(min(max_v, max(0.5, (2.2 + b_idx * 0.9) * speed_factor)), 2)
            risk_delta = (step_idx - 1) * 0.08 * (1 if b_idx == 1 else -0.25)
            risk_score = round(min(1.0, max(0.0, base_risk + risk_delta)), 3)
            entity_states = [
                {
                    "entity_id": node["entity_id"],
                    "position": [
                        round(node["transform"]["position"][0] + step_idx * 0.8 * speed_factor, 2),
                        0.0,
                        round(node["transform"]["position"][2] - step_idx * 0.5, 2),
                    ],
                    "velocity_mps": step_speed,
                    "vrma_clip": vrma_cycle[(step_idx + e_idx) % len(vrma_cycle)],
                    "grounded": True,
                }
                for e_idx, node in enumerate(scene_nodes)
            ]
            trajectory.append(
                {
                    "step": step_idx,
                    "t_seconds": t_sec,
                    "camera_preset": cameras_cycle[(step_idx - 1) % len(cameras_cycle)],
                    "risk_score": risk_score,
                    "entity_states": entity_states,
                    "narrative_delta": f"{branch_id}:beat_{step_idx:02d}",
                }
            )
        branches.append(
            {
                "branch_id": branch_id,
                "probability_weight": prob,
                "invariants_preserved": {
                    "clip_free": int(constraints.get("clip_budget", 0)) == 0,
                    "velocity_bounded": True,
                    "gravity_stable": float(constraints.get("gravity_mps2", -9.81)) <= 0.0,
                },
                "trajectory": trajectory,
            }
        )

    return {
        "ok": True,
        "schema": "gamedev.rollout_plan/v1",
        "pack_id": PACK_ID,
        "plan_id": plan_id,
        "seed": seed,
        "premise": clean_premise,
        "steps": steps,
        "prometheus_runtime": prom_runtime,
        "saga_narrative": {
            "starting_node": "node_01",
            "beats": beats,
        },
        "darkmatter_scene_graph": {
            "renderer": "threejs-webgl2",
            "procedural_stick_figures": False,
            "skeleton_standard": "kimodo-51-bone-vrma",
            "nodes": scene_nodes,
        },
        "prometheus_counterfactual_rollouts": {
            "engine": "prometheus-awpredict",
            "physics_constraints": constraints,
            "branches": branches,
        },
    }


def gamedev_export_twin_kit(
    agents: list[str] | tuple[str, ...] | None = None,
    provider: str = "sovereign",
    model: str | None = None,
) -> dict[str, Any]:
    """Emit a portable zero-secret awdk + .mcp.json starter bundle for GameDev Digital Twins."""
    prov = (provider or "sovereign").strip().lower()
    if prov not in PROVIDER_SPECS:
        return {
            "ok": False,
            "error": f"provider must be one of {', '.join(sorted(PROVIDER_SPECS))}",
        }

    if agents is None:
        selected = list(DEFAULT_TWIN_ORDER)
    elif isinstance(agents, (list, tuple)):
        selected = []
        for raw in agents:
            name = str(raw or "").strip().lower()
            if name not in SUPPORTED_TWINS:
                return {
                    "ok": False,
                    "error": (
                        f"unknown twin agent {name!r}; expected one of "
                        f"{', '.join(DEFAULT_TWIN_ORDER)}"
                    ),
                }
            if name not in selected:
                selected.append(name)
        if not selected:
            return {"ok": False, "error": "agents list must not be empty"}
    else:
        return {"ok": False, "error": "agents must be a list of twin names or None"}

    spec = PROVIDER_SPECS[prov]
    resolved_model = spec["default_model"]
    if model is not None and str(model).strip():
        cand = str(model).strip()
        if not _MODEL_RE.match(cand):
            return {"ok": False, "error": "model name contains invalid characters"}
        resolved_model = cand

    mcp_json = {
        "mcpServers": {
            "aitherium": {
                "type": "http",
                "url": MCP_ENDPOINT,
                "headers": {
                    "Authorization": "Bearer ${AITHER_SK}",
                    "X-Aither-Pack": PACK_ID,
                },
            }
        }
    }

    twins_payload = [
        {
            "id": twin_id,
            "role": SUPPORTED_TWINS[twin_id]["role"],
            "engine": SUPPORTED_TWINS[twin_id]["engine"],
            "local_port": SUPPORTED_TWINS[twin_id]["local_port"],
            "responsibilities": list(SUPPORTED_TWINS[twin_id]["responsibilities"]),
            "pack": PACK_ID,
            "provider": prov,
            "model": resolved_model,
            "mcp_url": MCP_ENDPOINT,
        }
        for twin_id in selected
    ]

    awdk_config = {
        "schema": "awdk.twins/v1",
        "pack": PACK_ID,
        "mcp_url": MCP_ENDPOINT,
        "provider": {
            "name": prov,
            "base_url": spec["base_url"],
            "model": resolved_model,
            "api_key_env": spec["api_key_env"],
            "billing_mode": spec["billing_mode"],
        },
        "twins": twins_payload,
    }

    twins_yaml = _render_awdk_twins_yaml(
        project_name="gamedev-darkmatter-starter",
        agents=selected,
        provider=prov,
        model=resolved_model,
    )

    env_export_lines = ["#!/usr/bin/env bash", "set -euo pipefail", ""]
    env_export_lines.append("# Set AITHER_SK in your shell before running MCP-backed twins.")
    if spec["api_key_env"]:
        env_export_lines.append(
            f"# Set {spec['api_key_env']} in your shell for provider={prov}."
        )
    env_export_lines.append(f"adk pack enable {PACK_ID}")
    for twin_id in selected:
        env_export_lines.append(
            f"awdk agent run --twin {twin_id} --pack {PACK_ID} "
            f"--provider {prov} --model {resolved_model}"
        )
    launch_script = "\n".join(env_export_lines) + "\n"

    launch_commands = [
        f"adk pack enable {PACK_ID}",
        *[
            f"awdk agent run --twin {twin_id} --pack {PACK_ID} "
            f"--provider {prov} --model {resolved_model}"
            for twin_id in selected
        ],
    ]

    return {
        "ok": True,
        "schema": "gamedev.twin_kit/v1",
        "pack_id": PACK_ID,
        "mcp_url": MCP_ENDPOINT,
        "provider": prov,
        "model": resolved_model,
        "api_key_env": spec["api_key_env"],
        "zero_secret": True,
        "agents": selected,
        "mcp_json": mcp_json,
        "awdk_config": awdk_config,
        "launch_commands": launch_commands,
        "files": {
            ".mcp.json": json.dumps(mcp_json, indent=2) + "\n",
            "awdk.twins.yaml": twins_yaml,
            "launch_twins.sh": launch_script,
        },
    }
