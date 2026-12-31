"""awbeam tool pack implementation — stdlib-only sovereign remote desktop control plane.

Zero GPLv3 code or binaries are vendored here: upstream Sunshine/Moonlight are probed
and orchestrated strictly over their public network/CLI interfaces as optional external
high-FPS transports, paired with AitherOS's own Apache-2.0 :9449 browser rescue lane.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

_NVENC_CODEC_BITS = 0x000200 | 0x010000 | 0x020000  # HEVC-10bit, AV1, AV1-10bit


def _default_host() -> str:
    return (os.environ.get("AWBEAM_HOST") or "127.0.0.1").strip() or "127.0.0.1"


def _host_vram_state_candidates() -> tuple[Path, ...]:
    cands: list[Path] = []
    explicit = (os.environ.get("AWBEAM_VRAM_STATE_PATH") or "").strip()
    if explicit:
        cands.append(Path(explicit).expanduser())
    data_dir = (os.environ.get("AITHER_DATA_DIR") or "").strip()
    if data_dir:
        cands.append(Path(data_dir).expanduser() / "compute" / "host_vram" / "state.json")
    cands.append(Path.home() / ".aither" / "compute" / "host_vram" / "state.json")
    return tuple(cands)


def _http_get(url: str, timeout: float = 2.0) -> Optional[str]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "awbeam-pack/0.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return resp.read().decode("utf-8", errors="replace")
    except (OSError, urllib.error.URLError, ValueError):
        return None


def _http_post_json(url: str, body: Dict[str, Any], timeout: float = 3.0) -> Optional[Dict[str, Any]]:
    try:
        raw = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=raw,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "awbeam-pack/0.1"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (OSError, urllib.error.URLError, ValueError):
        return None


def _tcp_open(host: str, port: int, timeout: float = 0.8) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def parse_sunshine_serverinfo(xml_text: Optional[str]) -> Optional[Dict[str, Any]]:
    """Parse Sunshine /serverinfo XML into structured state and NVENC codec capability."""
    if not xml_text or "<root" not in xml_text:
        return None
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError:
        return None

    def _txt(tag: str) -> str:
        el = root.find(tag)
        return (el.text or "").strip() if el is not None else ""

    raw_mask = _txt("ServerCodecModeSupport")
    try:
        codec_mask = int(raw_mask) if raw_mask else 0
    except ValueError:
        codec_mask = 0
    return {
        "hostname": _txt("hostname"),
        "state": _txt("state"),
        "currentgame": _txt("currentgame"),
        "local_ip": _txt("LocalIP"),
        "codec_mask": codec_mask,
        "nvenc_capable": bool(codec_mask & _NVENC_CODEC_BITS),
        "busy": _txt("state") == "SUNSHINE_SERVER_BUSY" or _txt("currentgame") not in ("", "0"),
    }


def _read_host_vram_remote_guard() -> Optional[Dict[str, Any]]:
    for p in _host_vram_state_candidates():
        try:
            if p.is_file():
                doc = json.loads(p.read_text(encoding="utf-8"))
                attr = (doc.get("report") or {}).get("attribution") or {}
                if isinstance(attr.get("remote_streaming"), dict):
                    return attr["remote_streaming"]
        except (OSError, ValueError):
            continue
    return None


def _tailscale_peers_raw() -> Dict[str, Any]:
    commands = [
        ["tailscale", "status", "--json"],
        ["podman", "exec", "aitheros-mesh-subnet-router", "tailscale", "status", "--json"],
    ]
    for cmd in commands:
        if not shutil.which(cmd[0]):
            continue
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=4, check=False)
            if p.returncode == 0 and p.stdout.strip().startswith("{"):
                return json.loads(p.stdout)
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
    return {}


def _probe_peer(name: str, ip: str, os_name: str, online: bool) -> Dict[str, Any]:
    transports: List[str] = []
    sunshine = None
    rescue = None
    if online and ip:
        sunshine_xml = _http_get(f"http://{ip}:47989/serverinfo", timeout=1.2)
        sunshine = parse_sunshine_serverinfo(sunshine_xml)
        if sunshine is not None:
            transports.append("sunshine_nvenc" if sunshine["nvenc_capable"] else "sunshine_software")
        rescue_raw = _http_get(f"http://{ip}:9449/api/status", timeout=1.0)
        if rescue_raw:
            try:
                rescue = json.loads(rescue_raw)
                transports.append("browser_rescue")
            except ValueError:
                pass
        if _tcp_open(ip, 22, timeout=0.6):
            transports.append("ssh")
    return {
        "name": name,
        "ip": ip,
        "os": os_name,
        "online": online,
        "transports": transports,
        "sunshine": sunshine,
        "rescue_url": f"http://{ip}:9449/" if "browser_rescue" in transports else None,
    }


def awbeam_hosts() -> Dict[str, Any]:
    """Discover AitherMesh peers and report live Sunshine NVENC, browser rescue (:9449), and SSH transports."""
    ts = _tailscale_peers_raw()
    peers_in: List[tuple[str, str, str, bool]] = []
    for peer in (ts.get("Peer") or {}).values():
        ips = peer.get("TailscaleIPs") or []
        ipv4 = next((x for x in ips if "." in str(x)), "")
        if not ipv4:
            continue
        name = str(peer.get("HostName") or peer.get("DNSName") or ipv4).split(".")[0]
        peers_in.append((name, ipv4, str(peer.get("OS") or "unknown"), bool(peer.get("Online", False))))

    results: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(_probe_peer, *row) for row in peers_in]
        for f in futs:
            try:
                results.append(f.result())
            except Exception:
                continue
    results.sort(key=lambda h: (not h["online"], h["name"]))
    return {"ok": True, "count": len(results), "hosts": results}


def awbeam_host_health(host: str = "") -> Dict[str, Any]:
    """Inspect a target host's Sunshine NVENC readiness, rescue lane (:9449), and local GPU TDR guard state."""
    target = str(host or _default_host()).strip()
    sunshine = parse_sunshine_serverinfo(_http_get(f"http://{target}:47989/serverinfo", timeout=2.0))
    rescue_raw = _http_get(f"http://{target}:9449/api/status", timeout=1.5)
    rescue_status = None
    if rescue_raw:
        try:
            rescue_status = json.loads(rescue_raw)
        except ValueError:
            rescue_status = None
    ports = {
        "sunshine_https_47984": _tcp_open(target, 47984, timeout=1.0),
        "sunshine_http_47989": _tcp_open(target, 47989, timeout=1.0),
        "sunshine_rtsp_48010": _tcp_open(target, 48010, timeout=1.0),
        "browser_rescue_9449": _tcp_open(target, 9449, timeout=1.0),
    }
    guard = _read_host_vram_remote_guard()
    if sunshine and sunshine["nvenc_capable"] and not sunshine["busy"]:
        verdict = "healthy"
    elif sunshine and not sunshine["nvenc_capable"]:
        verdict = "degraded_software_fallback"
    elif sunshine and sunshine["busy"]:
        verdict = "busy_session_active"
    elif rescue_status is not None:
        verdict = "rescue_only"
    else:
        verdict = "unreachable"
    return {
        "ok": verdict in ("healthy", "busy_session_active", "rescue_only"),
        "host": target,
        "verdict": verdict,
        "ports": ports,
        "sunshine": sunshine,
        "browser_rescue": {"reachable": rescue_status is not None, "url": f"http://{target}:9449/"},
        "host_vram_guard": guard,
    }


def awbeam_canary_nvenc(timeout_s: int = 6) -> Dict[str, Any]:
    """Run a bounded 3-frame h264_nvenc canary on the local host (or Windows host from WSL2)."""
    timeout_val = max(2, min(int(timeout_s or 6), 20))
    win_ps = shutil.which("powershell.exe") if os.name != "nt" else None
    t0 = time.monotonic()
    if win_ps and os.name != "nt":
        ps_cmd = (
            "$ff=(Get-Command ffmpeg -ErrorAction SilentlyContinue).Source; "
            "if(-not $ff){'MISSING'; exit 2}; "
            "$p=Start-Process -FilePath $ff -ArgumentList @('-nostdin','-y','-loglevel','error',"
            "'-f','lavfi','-i','testsrc=duration=0.1:size=640x360:rate=30','-c:v','h264_nvenc','-f','null','NUL') "
            "-NoNewWindow -PassThru; "
            f"if($p.WaitForExit({timeout_val * 1000})){{Write-Output ('EXIT='+$p.ExitCode); exit $p.ExitCode}} "
            "else{$p.Kill(); Write-Output 'TIMEOUT'; exit 124}"
        )
        try:
            p = subprocess.run(
                [win_ps, "-NoProfile", "-Command", ps_cmd],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_val + 6,
                check=False,
            )
            ms = int((time.monotonic() - t0) * 1000)
            return {
                "ok": p.returncode == 0,
                "target": "windows_host_nvenc",
                "elapsed_ms": ms,
                "detail": (p.stdout or p.stderr or "").strip()[:160],
            }
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "target": "windows_host_nvenc", "elapsed_ms": int((time.monotonic() - t0) * 1000), "detail": str(exc)}

    ff = shutil.which("ffmpeg")
    if not ff:
        return {"ok": False, "target": "local", "elapsed_ms": 0, "detail": "ffmpeg not found on PATH"}
    sink = "NUL" if os.name == "nt" else "/dev/null"
    try:
        p = subprocess.run(
            [ff, "-nostdin", "-y", "-loglevel", "error", "-f", "lavfi",
             "-i", "testsrc=duration=0.1:size=640x360:rate=30", "-c:v", "h264_nvenc", "-f", "null", sink],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_val,
            check=False,
        )
        ms = int((time.monotonic() - t0) * 1000)
        return {"ok": p.returncode == 0, "target": "local", "elapsed_ms": ms, "detail": (p.stderr or "ok").strip()[:160]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "target": "local", "elapsed_ms": int((time.monotonic() - t0) * 1000), "detail": f"timeout>{timeout_val}s"}


def awbeam_connect_info(host: str = "", app: str = "Desktop") -> Dict[str, Any]:
    """Recommend the best live transport (Sunshine NVENC vs :9449 browser rescue) and connect command."""
    health = awbeam_host_health(host)
    target = health["host"]
    chosen_app = str(app or "Desktop").strip() or "Desktop"
    sunshine = health.get("sunshine") or {}
    ssh_user = (os.environ.get("AWBEAM_SSH_USER") or os.environ.get("USER") or "user").strip()
    if health["verdict"] == "healthy":
        transport = "sunshine_nvenc"
        command = f"awnix-remote connect {target} --app {chosen_app}"
    elif health["browser_rescue"]["reachable"]:
        transport = "browser_rescue"
        command = f"awnix-remote view {target}"
    elif sunshine:
        transport = "sunshine_degraded"
        command = f"awnix-remote connect {target} --app {chosen_app}"
    else:
        transport = "unreachable"
        command = f"ssh {ssh_user}@{target}"
    return {
        "ok": transport in ("sunshine_nvenc", "browser_rescue"),
        "host": target,
        "app": chosen_app,
        "recommended_transport": transport,
        "command": command,
        "browser_rescue_url": f"http://{target}:9449/" if health["browser_rescue"]["reachable"] else None,
        "openaw_plugins_url": "https://www.openaw.org/plugins",
        "health": health,
    }


def awbeam_assist_session(
    action: str = "status",
    host: str = "",
    mode: str = "view",
    ttl_minutes: int = 15,
    issue: str = "",
    confirm_control: bool = False,
) -> Dict[str, Any]:
    """Inspect, request, or revoke a TTL-scoped support-assist session on an awbeam/awnix-remote host (:9449)."""
    act = str(action or "status").strip().lower()
    target = str(host or _default_host()).strip()
    base = f"http://{target}:9449"
    if act == "status":
        raw = _http_get(f"{base}/api/status", timeout=2.0)
        if not raw:
            return {"ok": False, "host": target, "error": "awnix-remote (:9449) unreachable"}
        try:
            data = json.loads(raw)
        except ValueError:
            return {"ok": False, "host": target, "error": "invalid status JSON"}
        return {"ok": True, "host": target, "assist": data.get("assist"), "status": data}
    if act == "request":
        norm_mode = "control" if str(mode).lower() in ("control", "interactive") else "view_only"
        if norm_mode == "control" and not confirm_control:
            return {
                "ok": False,
                "blocked": "approval_required",
                "reason": "Interactive control assist requires explicit owner confirmation (confirm_control=True or awdesk Decision Card).",
            }
        ttl_s = max(60, min(int(ttl_minutes or 15) * 60, 7200))
        res = _http_post_json(f"{base}/api/assist/grant", {"mode": norm_mode, "ttl_seconds": ttl_s, "issue": str(issue or "")})
        return {"ok": bool(res and res.get("ok")), "host": target, "result": res}
    if act == "revoke":
        res = _http_post_json(f"{base}/api/assist/revoke", {})
        return {"ok": bool(res and res.get("ok")), "host": target, "result": res}
    return {"ok": False, "error": f"unknown action {act!r}; expected status|request|revoke"}


def awbeam_recover_host(
    host: str = "",
    action: str = "check",
    confirm_b2: bool = False,
) -> Dict[str, Any]:
    """Diagnose or safely recover a wedged awbeam/Sunshine host (destructive actions fail closed without confirm_b2)."""
    act = str(action or "check").strip().lower()
    target = str(host or _default_host()).strip()
    if act == "check":
        return {"ok": True, "action": "check", "health": awbeam_host_health(target)}
    if act == "quit_stuck":
        awbeam_bin = shutil.which("awbeam") or str(Path.home() / ".local" / "bin" / "awbeam")
        if not Path(awbeam_bin).is_file():
            return {"ok": False, "action": "quit_stuck", "error": "awbeam client binary not present on this host"}
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
        p = subprocess.run([awbeam_bin, "quit", target], env=env, capture_output=True, text=True, timeout=12, check=False)
        return {"ok": p.returncode == 0 or "<cancel>1</cancel>" in (p.stdout + p.stderr), "action": "quit_stuck", "output": (p.stdout + p.stderr)[-400:]}
    if act in ("restart_sunshine", "reboot_host"):
        if not confirm_b2:
            return {
                "ok": False,
                "blocked": "approval_required",
                "action": act,
                "reason": f"Host recovery action {act!r} requires explicit confirm_b2=True (or owner Decision Card).",
            }
        return {
            "ok": True,
            "action": act,
            "host": target,
            "note": "Approved — hand off to elevated gpu_host_agent (--recover-remote) or host shutdown lane.",
        }
    return {"ok": False, "error": f"unknown action {act!r}; expected check|quit_stuck|restart_sunshine|reboot_host"}
