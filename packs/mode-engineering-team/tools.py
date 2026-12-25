"""Mode orchestration tools for Full Engineering Team (`mode-engineering-team`)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Optional

COMPOSED_PACKS = (
    "opencopilot-dev",
    "fusion-coding",
    "app-factory",
    "awpatch",
    "microsec_playbook",
    "deep-research",
    "aitherbrowser",
    "aither-brain-mcp",
    "secure-mcp",
)

VALID_PRESETS = ("byok-starter", "balanced", "max", "sovereign")


def eng_team_status(packs_root: str = "") -> dict[str, Any]:
    """Audit composed Engineering Team packs and local CLI verification toolchain."""
    search_dirs = [Path(__file__).resolve().parent.parent, Path.home() / ".aither" / "packs"]
    if (packs_root or "").strip():
        search_dirs.insert(0, Path(packs_root).expanduser())
    pack_states = {
        pid: any((d / pid).is_dir() for d in search_dirs if d.is_dir()) for pid in COMPOSED_PACKS
    }
    missing = [pid for pid, ok in pack_states.items() if not ok]
    toolchain = {
        name: bool(shutil.which(name))
        for name in ("adk", "awsh", "awnode", "awseal", "awwall", "ruff", "pytest", "git")
    }
    return {
        "ok": len(missing) == 0,
        "mode": "engineering-team",
        "composed_count": len(COMPOSED_PACKS),
        "present_count": len(COMPOSED_PACKS) - len(missing),
        "missing_packs": missing,
        "packs": pack_states,
        "toolchain": toolchain,
        "enable_command": "adk pack enable mode-engineering-team",
        "awsh_command": "awsh mode use engineering-team",
    }


def eng_team_task_plan(
    task: str,
    repo_path: str = ".",
    preset: str = "byok-starter",
) -> dict[str, Any]:
    """Generate a 5-stage multi-agent Task Engineering plan for solving an engineering problem."""
    clean_task = (task or "").strip()
    if len(clean_task) < 3:
        return {"ok": False, "error": "task description must be at least 3 characters"}
    p = (preset or "byok-starter").strip().lower()
    if p not in VALID_PRESETS:
        return {"ok": False, "error": f"preset must be one of {', '.join(VALID_PRESETS)}"}

    stages = [
        {
            "stage": 1,
            "role": "research_architect",
            "packs": ["aither-brain-mcp", "deep-research"],
            "goal": "Ground requirements in local repo manifests and prior art.",
        },
        {
            "stage": 2,
            "role": "implementer",
            "packs": ["opencopilot-dev", "fusion-coding", "app-factory"],
            "goal": f"Execute scoped edits using preset={p!r} inside {repo_path}.",
        },
        {
            "stage": 3,
            "role": "qa_verifier",
            "packs": ["aitherbrowser"],
            "goal": "Run unit tests, PQ quality checks, and live browser/API verification.",
        },
        {
            "stage": 4,
            "role": "security_gate",
            "packs": ["secure-mcp", "awpatch", "microsec_playbook"],
            "goal": "Check awwall egress policy, awseal integrity, and zero secret leaks.",
        },
        {
            "stage": 5,
            "role": "release_shepherd",
            "packs": ["opencopilot-dev"],
            "goal": "Open clean PR, verify CI green, merge to develop, and verify live surface.",
        },
    ]
    return {
        "ok": True,
        "mode": "engineering-team",
        "preset": p,
        "repo_path": str(Path(repo_path).expanduser()),
        "task": clean_task,
        "stages": stages,
    }


def eng_team_verify_checklist(
    changed_paths: Optional[list[str]] = None,
    require_pq: bool = True,
) -> dict[str, Any]:
    """Build the mechanical verification gate commands for a set of changed repository paths."""
    paths = [str(p).strip() for p in (changed_paths or []) if str(p).strip()]
    checks: list[dict[str, str]] = []
    py_files = [p for p in paths if p.endswith(".py")]
    if require_pq and py_files:
        checks.append(
            {
                "gate": "python_quality",
                "command": "python3.11 AitherOS/dev/tools/check_python_quality.py "
                + " ".join(py_files),
            }
        )
    if any("awpack/packs/" in p or p.startswith("packs/") for p in paths):
        checks.append(
            {
                "gate": "awpack_shelf",
                "command": "python3.11 awpack/tools/check_packs.py --self-test && "
                "python3.11 awpack/tools/check_packs.py",
            }
        )
        checks.append(
            {
                "gate": "pack_validate",
                "command": "adk pack validate <pack_dir> && adk pack dev <pack_dir>",
            }
        )
    if any(p.endswith((".ts", ".tsx", ".js", ".mjs")) for p in paths):
        checks.append({"gate": "js_ts_tests", "command": "npm test"})
    checks.append({"gate": "pytest", "command": "python3.11 -m pytest -v"})
    checks.append(
        {
            "gate": "security_seal",
            "command": "awwall list && awseal verify <artifact_dir>",
        }
    )
    return {
        "ok": True,
        "mode": "engineering-team",
        "changed_count": len(paths),
        "checks": checks,
    }
