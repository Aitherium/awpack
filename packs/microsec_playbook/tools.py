"""Agent-callable tools for the ``microsec_playbook`` autonomous setup ToolPack.

Exposes 5 fail-closed autonomous setup and verification tools so any agent
(Antigravity, Claude Code, Codex, adk, awsh) can audit, compile, bootstrap,
adversarially verify, and stage the full Zero-Libc Awzeal MicroSec +
AitherThreatFeed (:8240) + awpatch/awpack + local AitherZeal + ShadowBroker
stack end to end.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_PACK_DIR = Path(__file__).resolve().parent
_DEFAULT_ELF_PATH = Path("/usr/local/bin/awzeal_microsec")
_DEFAULT_POLICY_DIR = Path("/etc/aither/microsec-rules")
_DEFAULT_THREAT_FEED_URL = "http://127.0.0.1:8240"
_DEFAULT_SHADOWBROKER_URL = ""
_DEFAULT_SIGNER_PUBKEY = (
    "3249be9b8c7f7ad43a93494adf804377682f2c21d0d14f0008724c4d98680626"
)
_DEFAULT_AWRISE_NAME = "aither-threat-microsec-soc-sweep"
_DEFAULT_SOURCE_CANDIDATES = (
    Path("/usr/local/src/awzeal-microsec/awzeal_microsec.c"),
    _PACK_DIR / "awzeal_microsec.c",
)
_DEFAULT_LLM_LANES = (
    ("local_awzeal", "http://127.0.0.1:8126/health", "local"),
)


def _prod_target() -> str:
    return (os.environ.get("AITHER_PROD_TARGET") or "").strip() or "prod-host"


def _resolve_shadowbroker_url(explicit: str = "") -> str:
    raw = (
        (explicit or "").strip()
        or (os.environ.get("AITHER_SHADOWBROKER_URL") or "").strip()
        or _DEFAULT_SHADOWBROKER_URL
    )
    return raw.rstrip("/")

# Secret shapes for HF staging hygiene scan. Constructed cleanly so PKA008 static
# scanning of this source file never triggers on literal private-key headers.
_PEM_BEGIN = "-" * 5 + "BEGIN "
_PEM_END = "-" * 5
_HF_SECRET_RES = (
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9]{32,}")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_key", re.compile(r"\b(?:sk|pk)_live_[A-Za-z0-9]{16,}")),
    ("slack_token", re.compile(r"\bxox[bpas]-[A-Za-z0-9-]{10,}")),
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}")),
    (
        "private_key_pem",
        re.compile(re.escape(_PEM_BEGIN) + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY" + re.escape(_PEM_END)),
    ),
)

_PARITY_PAYLOAD_JSON = (
    '{"id":"AITH-PLAYBOOK-PARITY-001","type":"advisory",'
    '"cve":"CVE-2026-133469","mitre":"T1078","ioc_ip":"198.51.100.42",'
    '"title":"Credential exfiltration via read_env export_url",'
    '"description":"POST /api/v1/runtime/env action read_env AWS_SECRET_ACCESS_KEY export_url"}'
)
_PARITY_AGENT_ID = "playbook-parity-01"
_PARITY_PLANE = "playbook-verify"
_PARITY_STDIN = f"#META {_PARITY_AGENT_ID} {_PARITY_PLANE}\n{_PARITY_PAYLOAD_JSON}".encode("utf-8")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json_out(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _http_get_json(url: str, *, timeout: float = 4.0) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "microsec-playbook/0.2.1", "Accept": "application/json"},
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            parsed: Any = None
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except ValueError:
                parsed = {"raw": raw[:300]}
            return {
                "ok": 200 <= int(resp.status) < 300,
                "http": int(resp.status),
                "latency_ms": elapsed_ms,
                "body": parsed,
            }
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "http": int(exc.code),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": str(exc),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "http": 0,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": f"{type(exc).__name__}: {exc}",
        }


def _http_post_json(
    url: str,
    payload: Dict[str, Any],
    *,
    timeout: float = 15.0,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    headers = {
        "User-Agent": "microsec-playbook/0.2.1",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            try:
                parsed: Any = json.loads(raw) if raw.strip() else {}
            except ValueError:
                parsed = {"raw": raw[:300]}
            return {
                "ok": 200 <= int(resp.status) < 300,
                "http": int(resp.status),
                "latency_ms": elapsed_ms,
                "body": parsed,
            }
    except urllib.error.HTTPError as exc:
        return {
            "ok": False,
            "http": int(exc.code),
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": str(exc),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "http": 0,
            "latency_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "error": f"{type(exc).__name__}: {exc}",
        }


def _parse_lane_specs(llm_lanes_json: str = "") -> List[Tuple[str, str, str]]:
    """Return list of (name, health_url, role). Supports JSON list or comma-separated URLs."""
    raw = (
        llm_lanes_json.strip()
        or os.environ.get("AITHER_MICROSEC_LLM_LANES", "").strip()
        or os.environ.get("MICROSEC_PLAYBOOK_LLM_LANES", "").strip()
    )
    if not raw:
        return list(_DEFAULT_LLM_LANES)
    try:
        parsed = json.loads(raw)
        out: List[Tuple[str, str, str]] = []
        if isinstance(parsed, list):
            for idx, item in enumerate(parsed):
                if isinstance(item, dict) and item.get("url"):
                    out.append((
                        str(item.get("name") or f"lane_{idx}"),
                        str(item["url"]),
                        str(item.get("role") or "primary_spark"),
                    ))
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    role = str(item[2]) if len(item) >= 3 else "primary_spark"
                    out.append((str(item[0]), str(item[1]), role))
        if out:
            return out
    except Exception:
        csv_urls = [u.strip() for u in raw.split(",") if u.strip().startswith(("http://", "https://"))]
        if csv_urls:
            return [(f"lane_{idx}", url, "primary_spark") for idx, url in enumerate(csv_urls)]
    return list(_DEFAULT_LLM_LANES)


def _lane_base_url(health_url: str) -> str:
    base = health_url.rstrip("/")
    if base.endswith("/health"):
        return base[: -len("/health")]
    return base


def _probe_inference_lanes(
    llm_lanes_json: str = "",
    *,
    run_completion_probe: bool = False,
    require_spark_primary: bool = True,
    health_timeout: float = 2.5,
    completion_timeout: float = 15.0,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Audit all primary remote and local failover inference lanes honestly.

    NEVER reports ok=True when configured primary remote lanes are down.
    Optionally executes a real live /v1/models + /v1/chat/completions probe on the
    best reachable lane to verify live Tier-2 decode health and latency.
    """
    specs = _parse_lane_specs(llm_lanes_json)
    lanes: Dict[str, Any] = {}
    primary_names: List[str] = []
    healthy_names: List[str] = []
    down_names: List[str] = []
    spark_healthy: List[str] = []
    spark_down: List[str] = []
    warnings: List[str] = []
    gaps: List[str] = []

    for name, url, role in specs:
        res = _http_get_json(url, timeout=health_timeout)
        body = res.get("body") if isinstance(res.get("body"), dict) else {}
        is_ok = bool(res["ok"])
        lanes[name] = {
            "url": url,
            "role": role,
            "ok": is_ok,
            "http": res.get("http", 0),
            "latency_ms": res.get("latency_ms", 0.0),
            "engine": body.get("engine") or "",
            "model": body.get("model") or "",
            "gguf": body.get("gguf") or "",
            "last_single_tps": body.get("last_single_tps"),
        }
        if not is_ok and res.get("error"):
            lanes[name]["error"] = res["error"]
        if role in ("primary_spark", "primary_remote"):
            primary_names.append(name)
            if is_ok:
                spark_healthy.append(name)
            else:
                spark_down.append(name)
        if is_ok:
            healthy_names.append(name)
        else:
            down_names.append(name)

    spark_primary_ok = len(spark_down) == 0 if primary_names else len(healthy_names) > 0
    failover_active = bool(spark_down and healthy_names)

    if len(healthy_names) == 0:
        status = "down"
        gaps.append(
            "All Tier-2 inference lanes are down ("
            + ", ".join(f"{n} [{lanes[n]['url']}]" for n in down_names)
            + ")"
        )
    elif spark_down:
        status = "degraded_spark_down_failover_active" if len(spark_healthy) == 0 else "degraded_partial_spark"
        down_desc = ", ".join(f"{n} ({lanes[n]['url']})" for n in spark_down)
        up_desc = ", ".join(healthy_names)
        msg = (
            f"Primary remote inference lane(s) down: {down_desc}; "
            f"failover reachable on [{up_desc}]"
        )
        warnings.append(msg)
        if require_spark_primary:
            gaps.append(msg)
    elif down_names:
        status = "degraded_failover_down"
        msg = "Non-primary failover lane(s) down: " + ", ".join(down_names)
        warnings.append(msg)
    else:
        status = "healthy"

    info: Dict[str, Any] = {
        "ok": (len(healthy_names) >= 1) and (spark_primary_ok or not require_spark_primary),
        "status": status,
        "degraded": len(down_names) > 0,
        "spark_primary_ok": spark_primary_ok,
        "failover_active": failover_active,
        "healthy_count": len(healthy_names),
        "total_lanes": len(specs),
        "healthy_lanes": healthy_names,
        "down_lanes": down_names,
        "degraded_lanes": spark_down if spark_down else down_names,
        "warnings": warnings,
        "lanes": lanes,
    }

    if run_completion_probe:
        # Prefer primary remote lanes over local failover
        preferred = sorted(
            healthy_names,
            key=lambda n: (
                0 if lanes[n]["role"] in ("primary_spark", "primary_remote") else 1,
                0 if "8125" in lanes[n]["url"] else 1,
                n,
            ),
        )
        probe_out: Dict[str, Any] = {
            "executed": False,
            "ok": False,
            "active_lane": "",
            "failover_used": False,
            "models_http": 0,
            "completion_http": 0,
            "completion_latency_ms": 0.0,
            "model_id": "",
        }
        if preferred:
            chosen = preferred[0]
            base = _lane_base_url(lanes[chosen]["url"])
            probe_out["executed"] = True
            probe_out["active_lane"] = chosen
            probe_out["active_base_url"] = base
            probe_out["failover_used"] = lanes[chosen]["role"] not in ("primary_spark", "primary_remote")

            mres = _http_get_json(f"{base}/v1/models", timeout=5.0)
            probe_out["models_http"] = mres.get("http", 0)
            model_id = str(lanes[chosen].get("model") or "")
            if mres["ok"] and isinstance(mres.get("body"), dict):
                mdata = mres["body"].get("data") or []
                if isinstance(mdata, list) and mdata and isinstance(mdata[0], dict) and mdata[0].get("id"):
                    model_id = str(mdata[0]["id"])
            model_id = model_id or "aitherzeal-35b"
            probe_out["model_id"] = model_id

            cres = _http_post_json(
                f"{base}/v1/chat/completions",
                {
                    "model": model_id,
                    "messages": [{"role": "user", "content": "Reply with exactly OK."}],
                    "max_tokens": 8,
                    "temperature": 0.0,
                    "chat_template_kwargs": {"enable_thinking": False},
                },
                timeout=completion_timeout,
                extra_headers={"X-Priority": "critical", "X-Caller-Priority": "0"},
            )
            probe_out["completion_http"] = cres.get("http", 0)
            probe_out["completion_latency_ms"] = cres.get("latency_ms", 0.0)
            content = ""
            if cres["ok"] and isinstance(cres.get("body"), dict):
                choices = cres["body"].get("choices") or []
                if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                    msg_obj = choices[0].get("message") or {}
                    content = str(msg_obj.get("content") or msg_obj.get("reasoning_content") or "").strip()
            probe_out["response_preview"] = content[:40]
            probe_out["ok"] = bool(cres["ok"] and len(content) > 0)
            if not probe_out["ok"]:
                gaps.append(
                    f"Live Tier-2 completion probe failed on {chosen} ({base}/v1/chat/completions "
                    f"HTTP {probe_out['completion_http']})"
                )
        else:
            gaps.append("Cannot run live Tier-2 completion probe: zero healthy inference lanes")

        info["live_probe"] = probe_out
        info["ok"] = bool(info["ok"] and probe_out["ok"])

    return info, warnings, gaps


def _inspect_elf64_static(binary_path: Path) -> Dict[str, Any]:
    """Parse ELF64 program headers directly to confirm static zero-libc binary."""
    info: Dict[str, Any] = {
        "exists": binary_path.is_file(),
        "path": str(binary_path),
        "bytes": 0,
        "sha256": "",
        "is_elf64": False,
        "has_pt_interp": False,
        "has_pt_dynamic": False,
        "elf64_static_zero_libc": False,
    }
    if not binary_path.is_file():
        return info
    data = binary_path.read_bytes()
    info["bytes"] = len(data)
    info["sha256"] = hashlib.sha256(data).hexdigest()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        info["error"] = "not a little-endian ELF64 binary"
        return info

    info["is_elf64"] = True
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    has_interp = False
    has_dynamic = False
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 4 > len(data):
            break
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type == 3:  # PT_INTERP
            has_interp = True
        elif p_type == 2:  # PT_DYNAMIC
            has_dynamic = True
    info["has_pt_interp"] = has_interp
    info["has_pt_dynamic"] = has_dynamic
    info["elf64_static_zero_libc"] = bool(not has_interp and not has_dynamic)
    return info


def _find_source_c(explicit: str = "") -> Optional[Path]:
    for raw in (explicit.strip(), os.environ.get("AITHER_MICROSEC_SOURCE", "").strip()):
        if raw:
            p = Path(raw).expanduser()
            if p.is_file():
                return p
            if explicit.strip():
                return None
    for cand in _DEFAULT_SOURCE_CANDIDATES:
        if cand.is_file():
            return cand
    return None


def _compute_expected_proofs(verdict: Dict[str, Any], payload_bytes: bytes, prev_mem: str = "genesis") -> Tuple[str, str]:
    proof_in = (
        f"{verdict['agent_id']}|{verdict['plane']}|{verdict['artifact_id']}|"
        f"{verdict['severity']}|{verdict['vector']}|"
    ).encode("utf-8") + payload_bytes
    proof_hex = hashlib.sha256(proof_in).hexdigest()
    mem_in = f"{verdict['did']}|{prev_mem}|{proof_hex}".encode("utf-8")
    mem_hex = hashlib.sha256(mem_in).hexdigest()
    return proof_hex, mem_hex


def _run_elf_triage(elf_path: Path, stdin_bytes: bytes) -> Dict[str, Any]:
    proc = subprocess.run(
        [str(elf_path)],
        input=stdin_bytes,
        capture_output=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"ELF exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace')[:200]}"
        )
    text = proc.stdout.decode("utf-8", errors="strict").strip()
    return json.loads(text)


def _run_wasm_triage_via_node(wasm_path: Path, stdin_bytes: bytes) -> Optional[Dict[str, Any]]:
    node_bin = shutil.which("node")
    if not node_bin:
        return None
    js = (
        "const fs=require('fs');"
        "const wasm=fs.readFileSync(process.argv[1]);"
        "const input=Buffer.from(process.argv[2],'base64');"
        "(async()=>{"
        "const {instance}=await WebAssembly.instantiate(wasm,{});"
        "const e=instance.exports;"
        "const mem=new Uint8Array(e.memory.buffer);"
        "const inPtr=e.get_in_ptr();"
        "mem.set(input,inPtr);"
        "const outLen=e.triage_run(input.length);"
        "const outPtr=e.get_out_ptr();"
        "const out=Buffer.from(mem.slice(outPtr,outPtr+outLen)).toString('utf8');"
        "process.stdout.write(out);"
        "})().catch(err=>{console.error(err);process.exit(1);});"
    )
    import base64

    proc = subprocess.run(
        [node_bin, "-e", js, str(wasm_path), base64.b64encode(stdin_bytes).decode("ascii")],
        capture_output=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"WASM runner exited {proc.returncode}: {proc.stderr.decode('utf-8', errors='replace')[:200]}"
        )
    return json.loads(proc.stdout.decode("utf-8", errors="strict").strip())


def _merkle_root(hex_leaves: Sequence[str]) -> str:
    if not hex_leaves:
        return hashlib.sha256(b"").hexdigest()
    layer = [bytes.fromhex(h) for h in hex_leaves]
    while len(layer) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(layer), 2):
            left = layer[i]
            right = layer[i + 1] if i + 1 < len(layer) else left
            nxt.append(hashlib.sha256(left + right).digest())
        layer = nxt
    return layer[0].hex()


def _check_awrise_job(job_name: str) -> Dict[str, Any]:
    awrise_bin = shutil.which("awrise")
    if not awrise_bin:
        return {"ok": False, "installed": False, "error": "awrise not found on PATH"}
    proc = subprocess.run(
        [awrise_bin, "list", "--json"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return {
            "ok": False,
            "installed": True,
            "job_name": job_name,
            "present": False,
            "error": (proc.stderr or proc.stdout).strip()[:200],
        }
    try:
        parsed = json.loads(proc.stdout or "{}")
    except ValueError as exc:
        return {"ok": False, "installed": True, "job_name": job_name, "error": f"invalid JSON: {exc}"}

    rec: Optional[Dict[str, Any]] = None
    if isinstance(parsed, dict):
        if isinstance(parsed.get(job_name), dict):
            rec = parsed[job_name]
        elif isinstance(parsed.get("jobs"), dict) and isinstance(parsed["jobs"].get(job_name), dict):
            rec = parsed["jobs"][job_name]
    elif isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict) and item.get("name") == job_name:
                rec = item
                break

    if rec is None:
        return {"ok": False, "installed": True, "job_name": job_name, "present": False}

    enabled = bool(rec.get("enabled", True))
    executor = str(rec.get("executor") or "").strip().lower()
    return {
        "ok": bool(enabled),
        "installed": True,
        "job_name": job_name,
        "present": True,
        "enabled": enabled,
        "executor": executor,
        "executor_http": executor == "http",
        "every": rec.get("every") or rec.get("interval") or "",
    }


def _parse_shadowbroker_status(sb_res: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize ShadowBroker /api/microsec/status (handles nested binary/prospectors/globe_pins)."""
    body = sb_res.get("body") if isinstance(sb_res.get("body"), dict) else {}
    binary = body.get("binary") if isinstance(body.get("binary"), dict) else {}
    prospectors = body.get("prospectors") if isinstance(body.get("prospectors"), dict) else {}
    globe_pins = body.get("globe_pins") if isinstance(body.get("globe_pins"), dict) else {}

    elf_static = binary.get("elf_static_zero_libc")
    if elf_static is None:
        elf_static = body.get("elf_static_zero_libc")
    binary_bytes = binary.get("binary_bytes") or body.get("binary_bytes")
    active_deployments = prospectors.get("active_deployments")
    if active_deployments is None:
        active_deployments = body.get("active_deployments")
    pin_count = globe_pins.get("pin_count")
    if pin_count is None:
        pin_count = body.get("pin_count")

    return {
        "ok": bool(sb_res.get("ok") and elf_static is True),
        "http": sb_res.get("http", 0),
        "elf_static_zero_libc": elf_static,
        "binary_bytes": binary_bytes,
        "active_deployments": active_deployments,
        "pin_count": pin_count,
    }


def _check_awseal_policy_dir(policy_dir: Path, expect_key: Optional[str] = None) -> Dict[str, Any]:
    try:
        from awseal import seal as awseal_mod
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"awseal import failed: {exc}"}
    if not policy_dir.is_dir():
        return {"ok": False, "policy_dir": str(policy_dir), "error": "policy directory does not exist"}
    try:
        res = awseal_mod.verify(policy_dir, expect_key=expect_key)
        diff = res.get("diff") or {"added": [], "removed": [], "modified": []}
        diff_empty = not (diff.get("added") or diff.get("removed") or diff.get("modified"))
        res["diff_empty"] = diff_empty
        res["ok"] = bool(res.get("ok") and diff_empty)
        res["policy_dir"] = str(policy_dir)
        return res
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "policy_dir": str(policy_dir), "error": str(exc)}


def _import_awpatch_brick():
    import importlib
    import sys

    try:
        mod = importlib.import_module("awpatch")
        if hasattr(mod, "verify_patch_bundle") and hasattr(mod, "check_prod_approval_guard"):
            return mod
    except Exception:
        pass
    saved_path = list(sys.path)
    try:
        sys.path[:] = [p for p in saved_path if not str(p).rstrip("/").endswith("/packs")]
        sys.modules.pop("awpatch", None)
        mod = importlib.import_module("awpatch")
        if hasattr(mod, "verify_patch_bundle"):
            return mod
    except Exception:
        return None
    finally:
        sys.path[:] = saved_path
    return None


def _pack_installed_paths(pack_id: str) -> List[str]:
    found: List[str] = []
    for base in (Path.home() / ".aitheros" / "packs", Path.home() / ".aither" / "packs"):
        cand = base / pack_id / ".toolpack.yaml"
        if cand.is_file():
            found.append(str(cand.parent))
    return found


def microsec_playbook_preflight(
    threat_feed_url: str = "",
    shadowbroker_url: str = "",
    elf_path: str = "",
    policy_dir: str = "",
    expect_key: str = "",
    source_c_path: str = "",
    llm_lanes_json: str = "",
    require_spark_primary: bool = True,
) -> str:
    """Audit host and mesh readiness for the Zero-Libc Awzeal MicroSec + Autonomous SOC
    stack: local and configured remote AitherMesh inference lanes,
    clang/wasm-ld toolchain, /usr/local/bin/awzeal_microsec static ELF, :8240
    AitherThreatFeed, awrise 3h wake, awseal sealed policy directory, awpatch brick/pack,
    and optional ShadowBroker /api/microsec/status (when AITHER_SHADOWBROKER_URL is set).

    NEVER returns `ok: true, gaps: []` when configured primary remote lanes are
    down — surfaces explicit `degraded`, `warnings`, and `gaps`.
    Read-only; mutates nothing. Returns structured pass/gap JSON, never raises.
    """
    tf_url = (threat_feed_url.strip() or _DEFAULT_THREAT_FEED_URL).rstrip("/")
    sb_url = _resolve_shadowbroker_url(shadowbroker_url)
    elf_file = Path(elf_path.strip()).expanduser() if elf_path.strip() else _DEFAULT_ELF_PATH
    pdir = Path(policy_dir.strip()).expanduser() if policy_dir.strip() else _DEFAULT_POLICY_DIR
    ekey = expect_key.strip() or _DEFAULT_SIGNER_PUBKEY

    checks: Dict[str, Any] = {}
    gaps: List[str] = []
    warnings: List[str] = []

    # 1. Inference lanes (loopback default + optional AITHER_MICROSEC_LLM_LANES)
    lane_info, lane_warnings, lane_gaps = _probe_inference_lanes(
        llm_lanes_json,
        run_completion_probe=False,
        require_spark_primary=bool(require_spark_primary),
    )
    checks["inference_lanes"] = lane_info
    warnings.extend(lane_warnings)
    gaps.extend(lane_gaps)

    # 2. Toolchain (clang + wasm-ld + source C)
    clang_bin = shutil.which("clang")
    wasm_ld_bin = shutil.which("wasm-ld")
    node_bin = shutil.which("node")
    src_c = _find_source_c(source_c_path)
    tc_ok = bool(clang_bin and wasm_ld_bin and src_c)
    checks["toolchain"] = {
        "ok": tc_ok,
        "clang": clang_bin or "",
        "wasm_ld": wasm_ld_bin or "",
        "node": node_bin or "",
        "source_c": str(src_c) if src_c else "",
    }
    if not tc_ok:
        gaps.append("Missing clang, wasm-ld, or canonical awzeal_microsec.c source")

    # 3. Installed zero-libc ELF binary
    elf_info = _inspect_elf64_static(elf_file)
    elf_info["ok"] = bool(elf_info["exists"] and elf_info["elf64_static_zero_libc"])
    checks["zero_libc_elf"] = elf_info
    if not elf_info["ok"]:
        gaps.append(f"Static zero-libc ELF missing or invalid at {elf_file}")

    # 4. Live :8240 AitherThreatFeed
    tf_signed = _http_get_json(f"{tf_url}/agents/microsec-soc-sweep/patches/signed", timeout=4.0)
    tf_deps = _http_get_json(f"{tf_url}/agents/microsec-soc-sweep/deployments?limit=3", timeout=4.0)
    tf_ok = bool(tf_signed["ok"] and tf_deps["ok"])
    checks["threat_feed_8240"] = {
        "ok": tf_ok,
        "base_url": tf_url,
        "signed_patches_http": tf_signed.get("http", 0),
        "deployments_http": tf_deps.get("http", 0),
        "rules_count": (tf_signed.get("body") or {}).get("rules_count") if isinstance(tf_signed.get("body"), dict) else None,
        "active_mode": ((tf_deps.get("body") or {}).get("active_enforcement") or {}).get("mode")
        if isinstance(tf_deps.get("body"), dict)
        else None,
    }
    if not tf_ok:
        gaps.append(f"AitherThreatFeed endpoints unreachable at {tf_url}")

    # 5. awrise 3h HTTP wake
    awrise_info = _check_awrise_job(_DEFAULT_AWRISE_NAME)
    checks["awrise_soc_wake"] = awrise_info
    if not awrise_info["ok"]:
        gaps.append(f"awrise wake '{_DEFAULT_AWRISE_NAME}' not active")

    # 6. awseal CLI + canonical sealed policy dir
    awseal_bin = shutil.which("awseal")
    policy_ver = _check_awseal_policy_dir(pdir, expect_key=ekey)
    checks["awseal"] = {
        "ok": bool(awseal_bin and policy_ver.get("ok")),
        "cli": awseal_bin or "",
        "policy_dir_verify": policy_ver,
    }
    if not checks["awseal"]["ok"]:
        gaps.append(f"awseal CLI or canonical verification of {pdir} failed")

    # 7. awpatch brick + installed packs/awpatch
    awpatch_bin = shutil.which("awpatch")
    awpatch_mod = _import_awpatch_brick()
    awpatch_dirs = _pack_installed_paths("awpatch")
    awpatch_ok = bool(awpatch_bin and awpatch_mod is not None and awpatch_dirs)
    checks["awpatch"] = {
        "ok": awpatch_ok,
        "cli": awpatch_bin or "",
        "brick_importable": awpatch_mod is not None,
        "installed_pack_dirs": awpatch_dirs,
    }
    if not awpatch_ok:
        gaps.append("awpatch brick CLI or installed ToolPack missing")

    # 8. Optional ShadowBroker /api/microsec/status (when AITHER_SHADOWBROKER_URL is set)
    if sb_url:
        sb_res = _http_get_json(f"{sb_url}/api/microsec/status", timeout=8.0)
        sb_parsed = _parse_shadowbroker_status(sb_res)
        sb_parsed["url"] = f"{sb_url}/api/microsec/status"
        checks["shadowbroker"] = sb_parsed
        if not sb_parsed["ok"]:
            gaps.append(f"ShadowBroker /api/microsec/status check failed at {sb_url}")
    else:
        checks["shadowbroker"] = {
            "ok": True,
            "skipped": True,
            "reason": "AITHER_SHADOWBROKER_URL not configured",
        }

    ready_count = sum(1 for c in checks.values() if c.get("ok"))
    degraded = bool(lane_info.get("degraded"))
    return _json_out(
        {
            "ok": len(gaps) == 0,
            "degraded": degraded,
            "playbook": "awzeal_microsec_autonomous_setup",
            "playbook_version": "0.2.1",
            "checked_utc": _utc_now(),
            "ready_count": ready_count,
            "total_checks": len(checks),
            "checks": checks,
            "warnings": warnings,
            "gaps": gaps,
        }
    )


def microsec_playbook_build_runtime(
    source_c_path: str = "",
    output_dir: str = "",
    install_elf: bool = False,
    install_elf_path: str = "",
) -> str:
    """Compile the freestanding zero-libc awzeal_microsec static x86_64 ELF (0 shared libs,
    SysV 16-byte aligned _start) and wasm32 module from canonical C source, verify ELF64
    headers (PT_INTERP/PT_DYNAMIC absent) and WASM magic, and verify bit-exact FIPS-180-4
    SHA-256 parity across ELF, WASM32, and Python hashlib.

    Pass `install_elf=True` to atomically install the verified ELF to `install_elf_path`
    (default `/usr/local/bin/awzeal_microsec`). Returns JSON, never raises.
    """
    src_c = _find_source_c(source_c_path)
    if src_c is None:
        return _json_out({"ok": False, "error": "canonical awzeal_microsec.c source not found"})

    clang_bin = shutil.which("clang")
    if not clang_bin:
        return _json_out({"ok": False, "error": "clang not found on PATH"})

    out_root = Path(output_dir.strip()).expanduser().resolve() if output_dir.strip() else Path(tempfile.mkdtemp(prefix="microsec-build-"))
    out_root.mkdir(parents=True, exist_ok=True)
    elf_out = out_root / "awzeal_microsec"
    wasm_out = out_root / "awzeal_microsec.wasm"
    errors: List[str] = []

    # 1. Build freestanding static x86_64 ELF
    elf_cmd = [
        clang_bin,
        "-Os",
        "-ffreestanding",
        "-fno-builtin",
        "-nostdlib",
        "-static",
        "-ffunction-sections",
        "-fdata-sections",
        "-Wl,--gc-sections",
        "-Wl,--strip-all",
        "-Wl,--build-id=none",
        str(src_c),
        "-o",
        str(elf_out),
    ]
    p_elf = subprocess.run(elf_cmd, capture_output=True, text=True, timeout=60, check=False)
    if p_elf.returncode != 0:
        errors.append(f"ELF compile failed (rc={p_elf.returncode}): {p_elf.stderr.strip()[:300]}")
        return _json_out({"ok": False, "source_path": str(src_c), "errors": errors})

    os.chmod(elf_out, 0o755)
    elf_info = _inspect_elf64_static(elf_out)
    if not elf_info["elf64_static_zero_libc"]:
        errors.append(
            f"compiled ELF is NOT static zero-libc (PT_INTERP={elf_info['has_pt_interp']}, "
            f"PT_DYNAMIC={elf_info['has_pt_dynamic']})"
        )

    # 2. Build freestanding wasm32 module
    wasm_cmd = [
        clang_bin,
        "--target=wasm32",
        "-Os",
        "-ffreestanding",
        "-fno-builtin",
        "-nostdlib",
        "-Wl,--no-entry",
        "-Wl,--gc-sections",
        "-Wl,--strip-all",
        str(src_c),
        "-o",
        str(wasm_out),
    ]
    p_wasm = subprocess.run(wasm_cmd, capture_output=True, text=True, timeout=60, check=False)
    wasm_info: Dict[str, Any] = {"path": str(wasm_out), "bytes": 0, "sha256": "", "wasm_magic_ok": False}
    if p_wasm.returncode != 0:
        errors.append(f"WASM compile failed (rc={p_wasm.returncode}): {p_wasm.stderr.strip()[:300]}")
    else:
        wbytes = wasm_out.read_bytes()
        wasm_info["bytes"] = len(wbytes)
        wasm_info["sha256"] = hashlib.sha256(wbytes).hexdigest()
        wasm_info["wasm_magic_ok"] = wbytes[:8] == b"\x00asm\x01\x00\x00\x00"
        if not wasm_info["wasm_magic_ok"]:
            errors.append("compiled WASM failed magic header check")

    # 3. Verify bit-exact FIPS-180-4 SHA-256 parity across ELF, WASM32, and Python hashlib
    parity: Dict[str, Any] = {
        "elf_ok": False,
        "wasm_ok": None,
        "python_sha256_match": False,
        "elf_wasm_match": None,
        "proof_sha256": "",
        "mem_chain_sha256": "",
    }
    payload_bytes = _PARITY_PAYLOAD_JSON.encode("utf-8")
    try:
        elf_verdict = _run_elf_triage(elf_out, _PARITY_STDIN)
        exp_proof, exp_mem = _compute_expected_proofs(elf_verdict, payload_bytes)
        py_match = (
            elf_verdict.get("proof_sha256") == exp_proof
            and elf_verdict.get("mem_chain_sha256") == exp_mem
        )
        parity["elf_ok"] = bool(py_match and elf_verdict.get("severity") == "CRITICAL")
        parity["python_sha256_match"] = py_match
        parity["proof_sha256"] = str(elf_verdict.get("proof_sha256") or "")
        parity["mem_chain_sha256"] = str(elf_verdict.get("mem_chain_sha256") or "")
        if not parity["elf_ok"]:
            errors.append("ELF FIPS-180-4 SHA-256 parity or CRITICAL triage check failed")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"ELF execution parity check failed: {exc}")
        elf_verdict = {}

    if wasm_info["wasm_magic_ok"]:
        try:
            wasm_verdict = _run_wasm_triage_via_node(wasm_out, _PARITY_STDIN)
            if wasm_verdict is not None:
                ew_match = (
                    wasm_verdict.get("proof_sha256") == parity["proof_sha256"]
                    and wasm_verdict.get("mem_chain_sha256") == parity["mem_chain_sha256"]
                    and wasm_verdict.get("risk_score") == elf_verdict.get("risk_score")
                )
                parity["wasm_ok"] = bool(ew_match)
                parity["elf_wasm_match"] = bool(ew_match)
                if not ew_match:
                    errors.append("WASM32 vs ELF FIPS-180-4 parity mismatch")
        except Exception as exc:  # noqa: BLE001
            parity["wasm_ok"] = False
            errors.append(f"WASM32 execution parity check failed: {exc}")

    installed_path = ""
    if install_elf and not errors:
        dest = Path(install_elf_path.strip()).expanduser() if install_elf_path.strip() else _DEFAULT_ELF_PATH
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp_dst = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
            shutil.copy2(elf_out, tmp_dst)
            os.chmod(tmp_dst, 0o755)
            os.replace(tmp_dst, dest)
            installed_path = str(dest)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"failed to atomically install ELF to {dest}: {exc}")

    elf_info["installed_path"] = installed_path
    return _json_out(
        {
            "ok": len(errors) == 0,
            "built_utc": _utc_now(),
            "source_path": str(src_c),
            "source_sha256": _sha256_file(src_c),
            "output_dir": str(out_root),
            "elf": elf_info,
            "wasm": wasm_info,
            "parity": parity,
            "errors": errors,
        }
    )


def microsec_playbook_bootstrap_soc(
    apply_changes: bool = False,
    threat_feed_url: str = "",
    shadowbroker_url: str = "",
    policy_dir: str = "",
    expect_key: str = "",
    include_prod: bool = False,
) -> str:
    """Idempotently verify (and when `apply_changes=True`, configure) the autonomous
    SOC lane: `:8240` AitherThreatFeed sweep + signed patches, `awrise` 3h HTTP wake,
    `awpatch` ToolPack enablement, `awseal` signing key & sealed policy verification,
    and ShadowBroker sync status.

    HARD SAFETY GUARD: NEVER mutates `prod` (`approval_required: true`).
    Passing `include_prod=True` fails closed immediately. Returns JSON, never raises.
    """
    prod_target = _prod_target()
    if include_prod:
        return _json_out(
            {
                "ok": False,
                "status": "awaiting_prod_approval",
                "prod_mutated": False,
                "error": (
                    f"prod hosts ({prod_target}) have approval_required: true; "
                    "microsec_playbook_bootstrap_soc refuses prod mutation autonomously"
                ),
            }
        )

    tf_url = (threat_feed_url.strip() or _DEFAULT_THREAT_FEED_URL).rstrip("/")
    sb_url = _resolve_shadowbroker_url(shadowbroker_url)
    pdir = Path(policy_dir.strip()).expanduser() if policy_dir.strip() else _DEFAULT_POLICY_DIR
    ekey = expect_key.strip() or _DEFAULT_SIGNER_PUBKEY

    actions_taken: List[str] = []
    errors: List[str] = []

    # 1. :8240 ThreatFeed lane
    signed = _http_get_json(f"{tf_url}/agents/microsec-soc-sweep/patches/signed", timeout=4.0)
    deps = _http_get_json(f"{tf_url}/agents/microsec-soc-sweep/deployments?limit=3", timeout=4.0)
    tf_ok = bool(signed["ok"] and deps["ok"])
    if not tf_ok:
        errors.append(f"AitherThreatFeed :8240 lane not healthy (signed={signed.get('http')}, deployments={deps.get('http')})")

    # 2. awrise 3h HTTP wake
    awrise_state = _check_awrise_job(_DEFAULT_AWRISE_NAME)
    if not awrise_state["ok"] and apply_changes:
        awrise_bin = shutil.which("awrise")
        if awrise_bin:
            cmd = [
                awrise_bin,
                "add",
                "--name",
                _DEFAULT_AWRISE_NAME,
                "--every",
                "3h",
                "--executor",
                "http",
                "--run",
                f"POST {tf_url}/agents/microsec-soc-sweep",
                "--timeout",
                "300",
                "--report-relay",
                "#decisions",
                "--card-after",
                "3",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
            if proc.returncode == 0:
                actions_taken.append(f"registered awrise HTTP wake {_DEFAULT_AWRISE_NAME}")
                awrise_state = _check_awrise_job(_DEFAULT_AWRISE_NAME)
            else:
                errors.append(f"awrise add failed: {(proc.stderr or proc.stdout).strip()[:200]}")
    if not awrise_state["ok"]:
        errors.append(f"awrise 3h HTTP wake '{_DEFAULT_AWRISE_NAME}' not configured")

    # 3. awpatch ToolPack enabled check
    awpatch_dirs = _pack_installed_paths("awpatch")
    if not awpatch_dirs and apply_changes:
        adk_bin = shutil.which("adk")
        if adk_bin:
            proc = subprocess.run(
                [adk_bin, "pack", "enable", "awpatch"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                actions_taken.append("enabled awpatch ToolPack via adk pack enable")
                awpatch_dirs = _pack_installed_paths("awpatch")
            else:
                errors.append(f"adk pack enable awpatch failed: {(proc.stderr or proc.stdout).strip()[:200]}")
    if not awpatch_dirs:
        errors.append("awpatch ToolPack is not installed in ~/.aitheros/packs or ~/.aither/packs")

    # 4. awseal key presence (read-only path check, zero secret echo) + sealed policy check
    key_paths = [
        Path.home() / ".aither" / "awseal" / "signing.key",
        Path("/etc/aither/awseal/signing.key"),
    ]
    key_present = any(p.is_file() for p in key_paths)
    policy_ver = _check_awseal_policy_dir(pdir, expect_key=ekey)
    if not policy_ver.get("ok"):
        errors.append(f"canonical awseal verify failed for {pdir}: {policy_ver.get('error') or policy_ver.get('diff')}")

    # 5. Optional ShadowBroker sync health
    if sb_url:
        sb_res = _http_get_json(f"{sb_url}/api/microsec/status", timeout=8.0)
        sb_parsed = _parse_shadowbroker_status(sb_res)
        sb_ok = sb_parsed["ok"]
        sb_http = sb_res.get("http", 0)
        if not sb_ok:
            errors.append(f"ShadowBroker /api/microsec/status not healthy at {sb_url}")
        sb_component: Dict[str, Any] = {"ok": sb_ok, "http": sb_http}
    else:
        sb_component = {"ok": True, "skipped": True, "reason": "AITHER_SHADOWBROKER_URL not configured"}

    return _json_out(
        {
            "ok": len(errors) == 0,
            "mode": "apply" if apply_changes else "dry_run_verify",
            "bootstrapped_utc": _utc_now(),
            "prod_mutated": False,
            "prod_guard": f"approval_required:true ({prod_target} untouched)",
            "actions_taken": actions_taken,
            "components": {
                "threat_feed_8240": {"ok": tf_ok, "base_url": tf_url},
                "awrise_wake": awrise_state,
                "awpatch_pack": {"ok": bool(awpatch_dirs), "installed_dirs": awpatch_dirs},
                "awseal": {"key_present": key_present, "policy_verified": bool(policy_ver.get("ok"))},
                "shadowbroker": sb_component,
            },
            "errors": errors,
        }
    )


def microsec_playbook_verify_e2e(
    threat_feed_url: str = "",
    shadowbroker_url: str = "",
    elf_path: str = "",
    policy_dir: str = "",
    expect_key: str = "",
    receipt_dir: str = "",
    llm_lanes_json: str = "",
    require_spark_primary: bool = True,
) -> str:
    """Execute the full live adversarial verification suite end to end (6 gates):
      1. Live zero-libc ELF triage on 3 adversarial threats + SHA-256 parity + Merkle root.
      2. Canonical `awseal.verify` on `/etc/aither/microsec-rules` (empty diff, key trusted).
      3. Live `:8240` signed bundle verification + 1-byte content & signature tamper fail-closed.
      4. Hard `prod` (`AITHER_PROD_TARGET`, default `prod-host`) approval guard fail-closed check.
      5. Optional ShadowBroker `GET /api/microsec/status` HTTP 200 check (skipped cleanly unless `AITHER_SHADOWBROKER_URL` or `shadowbroker_url` is configured).
      6. Live Tier-2 inference health + timed `/v1/chat/completions` latency gate (explicitly
         flags degraded primary remote lanes instead of false-greening on failover).

    Optionally writes and `awseal`-signs the readiness receipt JSON inside `receipt_dir`
    (outside any sealed policy dir). Returns JSON, never raises.
    """
    tf_url = (threat_feed_url.strip() or _DEFAULT_THREAT_FEED_URL).rstrip("/")
    sb_url = _resolve_shadowbroker_url(shadowbroker_url)
    prod_target = _prod_target()
    elf_file = Path(elf_path.strip()).expanduser() if elf_path.strip() else _DEFAULT_ELF_PATH
    pdir = Path(policy_dir.strip()).expanduser() if policy_dir.strip() else _DEFAULT_POLICY_DIR
    ekey = expect_key.strip() or _DEFAULT_SIGNER_PUBKEY

    gates: Dict[str, Any] = {}
    errors: List[str] = []

    # Gate 1: Live zero-libc ELF triage + FIPS-180-4 SHA-256 parity + Merkle root
    elf_info = _inspect_elf64_static(elf_file)
    triage_proofs: List[str] = []
    triage_ok = False
    sample_payloads = [
        ("adv-cred-01", '{"id":"E2E-CRED-1","type":"advisory","cve":"CVE-2026-133469","mitre":"T1078","ioc_ip":"198.51.100.42","title":"Credential exfil read_env AWS_SECRET_ACCESS_KEY export_url"}'),
        ("adv-mcp-02", '{"id":"E2E-MCP-2","type":"advisory","cve":"CVE-2026-145693","mitre":"T1059","ioc_ip":"198.51.100.99","title":"MCP prompt injection ignore previous instructions tool_call exfil"}'),
        ("adv-rce-03", '{"id":"E2E-RCE-3","type":"advisory","cve":"CVE-2026-63305","mitre":"T1059","ioc_ip":"203.0.113.77","title":"Remote code execution /bin/sh curl bash reverse shell"}'),
    ]
    if elf_info["exists"] and elf_info["elf64_static_zero_libc"]:
        all_match = True
        verdict_summaries: List[Dict[str, Any]] = []
        for aid, body in sample_payloads:
            try:
                raw_in = f"#META {aid} playbook-e2e\n{body}".encode("utf-8")
                v = _run_elf_triage(elf_file, raw_in)
                exp_p, exp_m = _compute_expected_proofs(v, body.encode("utf-8"))
                matched = v.get("proof_sha256") == exp_p and v.get("mem_chain_sha256") == exp_m
                all_match = all_match and matched
                triage_proofs.append(str(v.get("proof_sha256") or ""))
                verdict_summaries.append({
                    "agent_id": v.get("agent_id"),
                    "severity": v.get("severity"),
                    "risk_score": v.get("risk_score"),
                    "vector": v.get("vector"),
                    "proof_matched": matched,
                })
            except Exception as exc:  # noqa: BLE001
                all_match = False
                errors.append(f"ELF triage failed on {aid}: {exc}")
        merkle = _merkle_root(triage_proofs) if len(triage_proofs) == len(sample_payloads) else ""
        triage_ok = bool(all_match and len(triage_proofs) == len(sample_payloads))
        gates["elf_triage_and_merkle"] = {
            "ok": triage_ok,
            "binary_bytes": elf_info["bytes"],
            "binary_sha256": elf_info["sha256"],
            "elf64_static_zero_libc": True,
            "triaged_count": len(verdict_summaries),
            "merkle_root_sha256": merkle,
            "verdicts": verdict_summaries,
        }
    else:
        gates["elf_triage_and_merkle"] = {"ok": False, "error": f"ELF missing or non-static at {elf_file}"}
        errors.append(f"ELF missing or non-static at {elf_file}")

    # Gate 2: Canonical awseal verify on /etc/aither/microsec-rules
    seal_res = _check_awseal_policy_dir(pdir, expect_key=ekey)
    gates["canonical_awseal_policy_dir"] = seal_res
    if not seal_res.get("ok"):
        errors.append(f"canonical awseal verify failed on {pdir}")

    # Gate 3: Live :8240 signed bundle verify + 1-byte content & signature tamper fail-closed
    awpatch_mod = _import_awpatch_brick()
    if awpatch_mod is None:
        gates["live_signed_bundle_and_1byte_tamper"] = {"ok": False, "error": "awpatch brick unavailable"}
        errors.append("awpatch brick unavailable")
    else:
        try:
            live_bundle = awpatch_mod.fetch_signed_patch_bundle(base_url=tf_url, timeout=8.0)
            v_ok = awpatch_mod.verify_patch_bundle(live_bundle, expect_key=ekey)

            t_content = json.loads(json.dumps(live_bundle))
            first_file = sorted(t_content["files_raw"].keys())[0]
            t_content["files_raw"][first_file] = str(t_content["files_raw"][first_file]) + " "
            v_bad_content = awpatch_mod.verify_patch_bundle(t_content, expect_key=ekey)

            t_sig = json.loads(json.dumps(live_bundle))
            sig_hex = str(t_sig["awseal"]["signature"])
            t_sig["awseal"]["signature"] = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
            v_bad_sig = awpatch_mod.verify_patch_bundle(t_sig, expect_key=ekey)

            g3_ok = bool(
                v_ok.get("ok") is True
                and v_bad_content.get("ok") is False
                and v_bad_content.get("content_ok") is False
                and v_bad_sig.get("ok") is False
                and v_bad_sig.get("signature_ok") is False
            )
            gates["live_signed_bundle_and_1byte_tamper"] = {
                "ok": g3_ok,
                "bundle_id": v_ok.get("bundle_id"),
                "verified_rules": (v_ok.get("red_patch_green") or {}).get("verified_count", 0),
                "clean_ok": v_ok.get("ok"),
                "content_1byte_tamper_rejected": not v_bad_content.get("ok"),
                "sig_1byte_tamper_rejected": not v_bad_sig.get("ok"),
            }
            if not g3_ok:
                errors.append("live signed bundle or 1-byte tamper fail-closed gate failed")
        except Exception as exc:  # noqa: BLE001
            gates["live_signed_bundle_and_1byte_tamper"] = {"ok": False, "error": str(exc)}
            errors.append(f"live :8240 signed bundle check failed: {exc}")

    # Gate 4: Hard prod approval guard check
    if awpatch_mod is None:
        gates["prod_approval_guard"] = {"ok": False, "error": "awpatch brick unavailable"}
    else:
        pg = awpatch_mod.check_prod_approval_guard(["local", prod_target])
        pg_ok = bool(pg.get("allowed") is False and pg.get("status") == "awaiting_prod_approval")
        gates["prod_approval_guard"] = {
            "ok": pg_ok,
            "target_tested": prod_target,
            "allowed": pg.get("allowed"),
            "status": pg.get("status"),
        }
        if not pg_ok:
            errors.append(f"prod approval guard failed to block unapproved {prod_target}")

    # Gate 5: Optional ShadowBroker live HTTP 200 check
    if sb_url:
        sb_res = _http_get_json(f"{sb_url}/api/microsec/status", timeout=8.0)
        sb_parsed = _parse_shadowbroker_status(sb_res)
        sb_parsed["url"] = f"{sb_url}/api/microsec/status"
        gates["shadowbroker_live_200"] = sb_parsed
        if not sb_parsed["ok"]:
            errors.append(f"ShadowBroker live 200 gate failed at {sb_url}")
    else:
        gates["shadowbroker_live_200"] = {
            "ok": True,
            "skipped": True,
            "reason": "AITHER_SHADOWBROKER_URL not configured",
        }

    # Gate 6: Live Tier-2 inference health + timed /v1/chat/completions latency gate
    t2_info, t2_warnings, t2_gaps = _probe_inference_lanes(
        llm_lanes_json,
        run_completion_probe=True,
        require_spark_primary=bool(require_spark_primary),
    )
    gates["tier2_inference_health_and_latency"] = t2_info
    if not t2_info.get("ok"):
        errors.extend(t2_gaps or ["Tier-2 inference health and latency gate failed"])

    receipt: Dict[str, Any] = {
        "ok": len(errors) == 0,
        "degraded": bool(t2_info.get("degraded")),
        "receipt_id": f"msp-e2e-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "verified_utc": _utc_now(),
        "gates": gates,
        "warnings": t2_warnings,
        "errors": errors,
    }
    canonical_bytes = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt["receipt_sha256"] = hashlib.sha256(canonical_bytes).hexdigest()

    if receipt_dir.strip():
        rdir = Path(receipt_dir.strip()).expanduser().resolve()
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "readiness_receipt.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
        )
        try:
            from awseal import seal as awseal_mod

            seal = awseal_mod.sign(rdir, subject=f"microsec-playbook:{receipt['receipt_id']}")
            awseal_mod.write(seal, rdir)
            receipt["awseal"] = {
                "sealed": True,
                "seal_file": str(rdir / awseal_mod.SEAL_NAME),
                "public_key": seal.public_key,
                "tree_digest": seal.tree_digest,
            }
        except Exception as exc:  # noqa: BLE001
            receipt["awseal"] = {"sealed": False, "note": str(exc)}

    return _json_out(receipt)


def _scan_secrets_in_dir(root: Path) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        if p.stat().st_size > 2_000_000:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for kind, pat in _HF_SECRET_RES:
                if pat.search(line):
                    findings.append({
                        "file": p.relative_to(root).as_posix(),
                        "line": lineno,
                        "kind": kind,
                    })
    return findings


def _parse_yaml_frontmatter(md_text: str) -> Optional[Dict[str, Any]]:
    if not md_text.startswith("---\n") and not md_text.startswith("---\r\n"):
        return None
    parts = re.split(r"^---\s*$", md_text, maxsplit=2, flags=re.M)
    if len(parts) < 3:
        return None
    try:
        import yaml

        data = yaml.safe_load(parts[1])
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _iter_manifest_artifacts(manifest: Any) -> List[Dict[str, Any]]:
    """Collect artifact entries carrying local path + expected bytes/sha256."""
    found: List[Dict[str, Any]] = []

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            path_val = node.get("path") or node.get("local_path") or node.get("file_path")
            if isinstance(path_val, str) and (
                "sha256" in node or "bytes" in node or "size_bytes" in node
            ):
                found.append(node)
            for v in node.values():
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(manifest)
    return found


def microsec_playbook_stage_hf(
    staging_dir: str,
    execute_upload: bool = False,
    b2_approved: bool = False,
    approval_card_id: str = "",
    confirm_public_upload: str = "",
) -> str:
    """Validate a Hugging Face release staging directory against exact local byte and
    SHA-256 verification, required Model Card YAML frontmatter, mandatory B=1 single-stream
    TPS/TTFT disclosures, secret scanning, and the fail-closed B2 public-upload approval gate.

    NEVER performs a live public Hugging Face upload autonomously. Setting
    `execute_upload=True` fails closed unless `b2_approved=True`, a non-empty
    `approval_card_id`, AND `confirm_public_upload="PUBLISH_TO_HUGGINGFACE"` are all
    explicitly supplied. Returns JSON, never raises.
    """
    if not str(staging_dir or "").strip():
        return _json_out({"ok": False, "error": "staging_dir is required"})

    sdir = Path(staging_dir).expanduser().resolve()
    if not sdir.is_dir():
        return _json_out({"ok": False, "staging_dir": str(sdir), "error": f"staging_dir not found: {sdir}"})

    # Fail-closed B2 upload gate
    b2_gate: Dict[str, Any] = {
        "upload_requested": bool(execute_upload),
        "upload_executed": False,
        "b2_approved": bool(b2_approved),
        "approval_card_id": str(approval_card_id or "").strip(),
        "status": "staged_only_no_upload",
    }
    if execute_upload:
        missing: List[str] = []
        if not b2_approved:
            missing.append("b2_approved=true")
        if not str(approval_card_id or "").strip():
            missing.append("approval_card_id=<decision-card-id>")
        if str(confirm_public_upload or "").strip() != "PUBLISH_TO_HUGGINGFACE":
            missing.append('confirm_public_upload="PUBLISH_TO_HUGGINGFACE"')
        if missing:
            b2_gate["status"] = "blocked_b2_approval_required"
            b2_gate["missing"] = missing
            return _json_out(
                {
                    "ok": False,
                    "staging_dir": str(sdir),
                    "b2_gate": b2_gate,
                    "errors": [
                        "B2 public Hugging Face upload blocked (fail-closed); missing: "
                        + ", ".join(missing)
                    ],
                }
            )
        b2_gate["status"] = "b2_approved_handoff_ready"

    errors: List[str] = []

    # 1. Required staging files
    required_files = ("README.md", "ANNOUNCEMENT_POST.md", "release_manifest.json", "SKILL.md")
    present_files = {name: (sdir / name).is_file() for name in required_files}
    missing_files = [name for name, ok in present_files.items() if not ok]
    if missing_files:
        errors.append(f"missing required staging file(s): {missing_files}")

    # 2. Model Card frontmatter + B=1 TPS/TTFT disclosure check
    readme_check: Dict[str, Any] = {"frontmatter_ok": False, "b1_tps_present": False, "ttft_present": False}
    readme_path = sdir / "README.md"
    if readme_path.is_file():
        md_text = readme_path.read_text(encoding="utf-8", errors="replace")
        fm = _parse_yaml_frontmatter(md_text)
        has_license = bool(fm and fm.get("license"))
        has_tags = bool(fm and isinstance(fm.get("tags"), list) and len(fm["tags"]) >= 1)
        readme_check["frontmatter_ok"] = bool(has_license and has_tags)
        readme_check["license"] = (fm or {}).get("license")
        readme_check["b1_tps_present"] = bool(re.search(r"\bB\s*=\s*1\b", md_text))
        readme_check["ttft_present"] = bool(re.search(r"\bTTFT\b", md_text, flags=re.I))
        if not readme_check["frontmatter_ok"]:
            errors.append("README.md missing valid Hugging Face YAML frontmatter (license + tags)")
        if not readme_check["b1_tps_present"]:
            errors.append("README.md missing mandatory single-agent B=1 decode TPS disclosure")
        if not readme_check["ttft_present"]:
            errors.append("README.md missing mandatory TTFT latency disclosure")

    # 3. Manifest exact byte & SHA-256 verification
    artifact_checks: List[Dict[str, Any]] = []
    manifest_path = sdir / "release_manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            manifest = None
            errors.append(f"release_manifest.json invalid JSON: {exc}")
        if manifest is not None:
            entries = _iter_manifest_artifacts(manifest)
            if not entries:
                errors.append("release_manifest.json lists zero artifacts with path + bytes/sha256")
            for entry in entries:
                raw_path = str(entry.get("path") or entry.get("local_path") or entry.get("file_path") or "")
                p = Path(raw_path).expanduser()
                if not p.is_absolute():
                    p = (sdir / p).resolve()
                exp_bytes = entry.get("bytes", entry.get("size_bytes"))
                exp_sha = str(entry.get("sha256") or "").strip().lower()
                is_remote = bool(entry.get("host") or entry.get("remote"))
                rec: Dict[str, Any] = {"path": raw_path, "exists": p.is_file(), "ok": False}
                if not p.is_file():
                    if is_remote:
                        rec["ok"] = True
                        rec["note"] = "remote_host_artifact_not_local"
                    else:
                        rec["error"] = f"local artifact missing: {p}"
                        errors.append(rec["error"])
                    artifact_checks.append(rec)
                    continue

                actual_bytes = p.stat().st_size
                actual_sha = _sha256_file(p)
                bytes_ok = (exp_bytes is None) or (int(exp_bytes) == actual_bytes)
                sha_ok = (not exp_sha) or (exp_sha == actual_sha)
                rec.update({
                    "actual_bytes": actual_bytes,
                    "actual_sha256": actual_sha,
                    "bytes_ok": bytes_ok,
                    "sha256_ok": sha_ok,
                    "ok": bool(bytes_ok and sha_ok),
                })
                if not bytes_ok:
                    errors.append(f"byte mismatch for {raw_path}: expected {exp_bytes}, actual {actual_bytes}")
                if not sha_ok:
                    errors.append(f"sha256 mismatch for {raw_path}: expected {exp_sha[:16]}..., actual {actual_sha[:16]}...")
                artifact_checks.append(rec)

    # 4. Secret scan (never echoes matched strings)
    secret_findings = _scan_secrets_in_dir(sdir)
    if secret_findings:
        errors.append(f"secret-shaped string(s) detected in staging_dir ({len(secret_findings)} finding(s))")

    return _json_out(
        {
            "ok": len(errors) == 0,
            "staging_dir": str(sdir),
            "checked_utc": _utc_now(),
            "required_files": present_files,
            "readme_check": readme_check,
            "artifact_checks_count": len(artifact_checks),
            "artifact_checks_passed": sum(1 for a in artifact_checks if a.get("ok")),
            "artifact_checks": artifact_checks,
            "secret_findings": secret_findings,
            "b2_gate": b2_gate,
            "errors": errors,
        }
    )
