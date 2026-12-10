"""Agent-callable tools for the math-swarm awpack."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional

_PACK_DIR = os.path.dirname(os.path.abspath(__file__))
if _PACK_DIR not in sys.path:
    sys.path.insert(0, _PACK_DIR)

from engine import dispatch_github_actions_swarm, run_abc_swarm
from verifiers import lean_version, verify_abc_triple, verify_lean4, verify_ramsey_coloring, verify_z3_smt2


async def math_swarm_status() -> Dict[str, Any]:
    """Report readiness of Lean 4, Z3, SymPy, AWS CLI, and GitHub Actions."""
    z3_ver = None
    try:
        import z3
        z3_ver = z3.get_version_string()
    except Exception:
        pass
    sympy_ver = None
    try:
        import sympy
        sympy_ver = sympy.__version__
    except Exception:
        pass
    return {
        "ok": True,
        "lean4": lean_version(),
        "z3": z3_ver,
        "sympy": sympy_ver,
        "aws_cli": shutil.which("aws"),
        "gh_cli": "/usr/bin/gh" if os.path.isfile("/usr/bin/gh") else shutil.which("gh"),
    }


async def math_swarm_verify_lean(code: str, timeout_s: float = 30.0) -> Dict[str, Any]:
    """Mechanically verify a Lean 4 proof against the Lean 4 kernel (no sorry/admit/axiom)."""
    return verify_lean4(code, timeout_s=timeout_s)


async def math_swarm_verify_witness(
    kind: str,
    a: Optional[int] = None,
    b: Optional[int] = None,
    c: Optional[int] = None,
    smt2: Optional[str] = None,
    n: Optional[int] = None,
    k: Optional[int] = None,
    adj_upper: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Verify an abc triple, Z3 SMT2 formula, or Ramsey graph coloring."""
    if kind == "abc":
        return verify_abc_triple(int(a or 0), int(b or 0), int(c or 0))
    if kind == "z3":
        return verify_z3_smt2(str(smt2 or ""))
    if kind == "ramsey":
        return verify_ramsey_coloring(int(n or 0), int(k or 0), list(adj_upper or []))
    return {"ok": False, "error": f"Unknown witness kind: {kind}"}


async def math_swarm_run(
    problem: str = "abc_quality_hunter",
    num_agents: int = 10000,
    seed: int = 42,
    min_quality: float = 1.25,
    workers: int = 8,
    ledger_path: Optional[str] = "/opt/aither-cai/state/math-swarm/abc_ledger.jsonl",
) -> Dict[str, Any]:
    """Run a local CPU-verified evolutionary math swarm."""
    if problem == "abc_quality_hunter":
        return run_abc_swarm(
            num_agents=num_agents,
            seed=seed,
            min_quality=min_quality,
            workers=workers,
            ledger_path=ledger_path,
        )
    return {"ok": False, "error": f"Unsupported problem: {problem}"}


async def math_swarm_dispatch_cloud(
    backend: str = "github_actions",
    repo: str = "Aitherium/AitherOS",
    problem: str = "abc_quality_hunter",
    shards: int = 10,
    agents_per_shard: int = 10000,
) -> Dict[str, Any]:
    """Dispatch distributed verification shards to GitHub Actions or AWS Lambda."""
    if backend == "github_actions":
        return dispatch_github_actions_swarm(
            repo=repo,
            problem=problem,
            shards=shards,
            agents_per_shard=agents_per_shard,
        )
    return {"ok": False, "error": f"Unsupported cloud backend: {backend}"}
