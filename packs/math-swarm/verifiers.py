"""Mechanical zero-LLM verifiers for math-swarm (Lean 4, Z3, abc-triples, Ramsey)."""
from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional

FORBIDDEN_LEAN_TOKENS = (
    r"\bsorry\b",
    r"\badmit\b",
    r"\baxiom\b",
    r"\bunsafe\b",
    r"\bimplemented_by\b",
    r"\bextern\b",
)


def find_lean_bin() -> Optional[str]:
    for candidate in (
        shutil.which("lean"),
        os.path.expanduser("~/.elan/bin/lean"),
        "/root/.elan/bin/lean",
    ):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def lean_version() -> Optional[str]:
    lb = find_lean_bin()
    if not lb:
        return None
    p = subprocess.run([lb, "--version"], text=True, capture_output=True, timeout=10)
    return p.stdout.strip().splitlines()[0] if p.returncode == 0 and p.stdout.strip() else None


def verify_lean4(code: str, timeout_s: float = 30.0) -> Dict[str, Any]:
    """Compile a candidate Lean 4 snippet against the real Lean 4 kernel.

    Hard-rejects `sorry`, `admit`, `axiom`, `unsafe`, `implemented_by`, `extern`
    so an LLM cannot cheat a proof.
    """
    t0 = time.perf_counter()
    for pat in FORBIDDEN_LEAN_TOKENS:
        if re.search(pat, code):
            return {
                "ok": True,
                "verified": False,
                "rejected_reason": f"forbidden_token:{pat}",
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
                "errors": [f"Forbidden token matched: {pat}"],
            }

    lb = find_lean_bin()
    if not lb:
        return {
            "ok": False,
            "verified": False,
            "rejected_reason": "lean_not_installed",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "errors": ["Lean 4 binary not found in PATH or ~/.elan/bin/lean"],
        }

    with tempfile.NamedTemporaryFile("w", suffix=".lean", delete=False) as tf:
        tf.write(code)
        tmp_path = tf.name

    try:
        p = subprocess.run(
            [lb, tmp_path],
            text=True,
            capture_output=True,
            timeout=timeout_s,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        out = (p.stdout + "\n" + p.stderr).strip()
        if p.returncode == 0:
            return {
                "ok": True,
                "verified": True,
                "elapsed_ms": elapsed_ms,
                "errors": [],
                "output": out[:1000],
            }
        return {
            "ok": True,
            "verified": False,
            "elapsed_ms": elapsed_ms,
            "errors": [line for line in out.splitlines() if line.strip()][:20],
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": True,
            "verified": False,
            "rejected_reason": "timeout",
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
            "errors": [f"Lean 4 kernel timed out after {timeout_s}s"],
        }
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _radical(n: int) -> int:
    """Compute exact squarefree radical rad(n) = product of distinct prime factors."""
    try:
        from sympy import factorint
        factors = factorint(n)
        rad = 1
        for p in factors:
            rad *= p
        return rad
    except Exception:
        rad = 1
        d = 2
        x = n
        while d * d <= x:
            if x % d == 0:
                rad *= d
                while x % d == 0:
                    x //= d
            d += 1 if d == 2 else 2
        if x > 1:
            rad *= x
        return rad


def verify_abc_triple(a: int, b: int, c: int) -> Dict[str, Any]:
    """Exact verifier for abc-conjecture triples: a + b = c, gcd(a, b) = 1.

    Returns exact quality q(a, b, c) = log(c) / log(rad(a * b * c)).
    """
    t0 = time.perf_counter()
    if a <= 0 or b <= 0 or c <= 0:
        return {"ok": True, "verified": False, "reason": "non_positive", "quality": 0.0}
    if a + b != c:
        return {"ok": True, "verified": False, "reason": "sum_mismatch", "quality": 0.0}
    if math.gcd(a, b) != 1:
        return {"ok": True, "verified": False, "reason": "not_coprime", "quality": 0.0}
    rad = _radical(a) * _radical(b) * _radical(c)
    # Since a, b, c are pairwise coprime, rad(abc) = rad(a)*rad(b)*rad(c)
    if rad <= 1:
        return {"ok": True, "verified": False, "reason": "rad_le_1", "quality": 0.0}
    quality = math.log(c) / math.log(rad)
    return {
        "ok": True,
        "verified": True,
        "a": a,
        "b": b,
        "c": c,
        "rad_abc": rad,
        "quality": round(quality, 6),
        "is_abc_hit": quality > 1.0,
        "is_high_quality": quality >= 1.4,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
    }


def verify_z3_smt2(smt2: str, timeout_ms: int = 5000) -> Dict[str, Any]:
    """Run real Z3 SMT2 solver with bounded timeout."""
    t0 = time.perf_counter()
    try:
        import z3
    except ImportError:
        return {"ok": False, "verified": False, "error": "z3-solver not installed"}

    try:
        solver = z3.Solver()
        solver.set("timeout", int(timeout_ms))
        assertions = z3.parse_smt2_string(smt2)
        solver.add(assertions)
        res = solver.check()
        status = str(res)
        model_str = str(solver.model())[:1000] if res == z3.sat else None
        return {
            "ok": True,
            "verified": status in ("sat", "unsat"),
            "status": status,
            "model": model_str,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        }
    except Exception as exc:
        return {
            "ok": False,
            "verified": False,
            "error": str(exc)[:500],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        }


def verify_ramsey_coloring(n: int, k: int, adj_upper: List[int]) -> Dict[str, Any]:
    """Verify whether a 2-coloring of K_n (upper-triangular bitlist) avoids monochromatic K_k."""
    t0 = time.perf_counter()
    expected = n * (n - 1) // 2
    if len(adj_upper) != expected:
        return {"ok": True, "verified": False, "reason": f"expected {expected} edges, got {len(adj_upper)}"}
    mat = [[0] * n for _ in range(n)]
    idx = 0
    for i in range(n):
        for j in range(i + 1, n):
            c = 1 if adj_upper[idx] else 0
            mat[i][j] = mat[j][i] = c
            idx += 1

    from itertools import combinations
    mono_cliques = 0
    for comb in combinations(range(n), k):
        c0 = mat[comb[0]][comb[1]]
        if all(mat[u][v] == c0 for idx_u, u in enumerate(comb) for v in comb[idx_u + 1:]):
            mono_cliques += 1

    return {
        "ok": True,
        "verified": mono_cliques == 0,
        "n": n,
        "k": k,
        "monochromatic_cliques": mono_cliques,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
