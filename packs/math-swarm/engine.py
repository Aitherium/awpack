"""Evolutionary / multi-shard verified math swarm engine."""
from __future__ import annotations

import json
import math
import os
import random
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from verifiers import verify_abc_triple, verify_lean4, verify_z3_smt2


SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97]


def _gen_smooth_number(rng: random.Random, max_factors: int = 4, max_exp: int = 12, max_val: int = 10**12) -> int:
    val = 1
    k = rng.randint(1, max_factors)
    primes = rng.sample(SMALL_PRIMES[:14], k)
    for p in primes:
        e = rng.randint(1, max_exp)
        cand = val * (p ** e)
        if cand <= max_val:
            val = cand
    return val


def run_abc_swarm(
    *,
    num_agents: int = 10000,
    seed: int = 42,
    min_quality: float = 1.25,
    workers: int = 8,
    ledger_path: Optional[str] = None,
    shared_context: Optional[Any] = None,
    shard_id: str = "shard-0",
    wake_schedule: Optional[str] = None,
) -> Dict[str, Any]:
    """Fan out `num_agents` smooth-power-sum candidates to hunt high-quality abc triples.

    Uses zero GPU (100% CPU), exact SymPy radical verification, records every
    abc hit above `min_quality` to a JSONL ledger, and optionally compresses
    verified shard receipts into an Agensh-style ``SwarmSharedContext`` gist board
    so higher-tier LLM agents can query 100k-agent discoveries via grep/unfold.
    """
    t0 = time.perf_counter()
    per_worker = max(1, num_agents // max(1, workers))

    def _worker_shard(shard_idx: int) -> List[Dict[str, Any]]:
        rng = random.Random(seed + shard_idx * 1000003)
        hits: List[Dict[str, Any]] = []
        seen = set()
        for _ in range(per_worker):
            a = _gen_smooth_number(rng, max_factors=3, max_exp=14)
            b = _gen_smooth_number(rng, max_factors=3, max_exp=14)
            if a > b:
                a, b = b, a
            if a == b or math.gcd(a, b) != 1:
                continue
            key = (a, b)
            if key in seen:
                continue
            seen.add(key)
            c = a + b
            res = verify_abc_triple(a, b, c)
            if res.get("verified") and res.get("quality", 0.0) >= min_quality:
                hits.append(res)
        return hits

    all_hits: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for shard_hits in ex.map(_worker_shard, range(workers)):
            all_hits.extend(shard_hits)

    # Deduplicate and sort by quality descending
    dedup = {}
    for h in all_hits:
        dedup[(h["a"], h["b"], h["c"])] = h
    ranked = sorted(dedup.values(), key=lambda x: x["quality"], reverse=True)
    elapsed_s = round(time.perf_counter() - t0, 3)

    if ledger_path:
        os.makedirs(os.path.dirname(ledger_path), exist_ok=True)
        with open(ledger_path, "a") as lf:
            for h in ranked[:50]:
                lf.write(json.dumps({"kind": "abc_triple", **h}) + "\n")

    published_gists: List[str] = []
    if shared_context is not None and callable(
        getattr(shared_context, "ingest_shard_receipt", None)
    ):
        admitted = shared_context.ingest_shard_receipt(
            shard_id=shard_id,
            agents_evaluated=per_worker * workers,
            hits=ranked[:25],
            problem="abc_quality_hunter",
            verdict="sympy-verified",
        )
        published_gists = [str(e.get("label") or "") for e in admitted if e.get("label")]

    return {
        "ok": True,
        "problem": "abc_quality_hunter",
        "shard_id": shard_id,
        "agents_evaluated": per_worker * workers,
        "workers": workers,
        "elapsed_s": elapsed_s,
        "agents_per_sec": round((per_worker * workers) / max(elapsed_s, 1e-6), 1),
        "hits_above_threshold": len(ranked),
        "min_quality": min_quality,
        "top_hits": ranked[:10],
        "ledger_path": ledger_path,
        "wake_schedule": wake_schedule,
        "published_gists": published_gists,
    }


def dispatch_github_actions_swarm(
    *,
    repo: str = "Aitherium/AitherOS",
    workflow: str = "math-swarm-verify.yml",
    problem: str = "abc_quality_hunter",
    shards: int = 10,
    agents_per_shard: int = 10000,
    ref: str = "develop",
) -> Dict[str, Any]:
    """Dispatch distributed verification shards via GitHub Actions workflow_dispatch."""
    gh_bin = "/usr/bin/gh" if os.path.isfile("/usr/bin/gh") else "gh"
    cmd = [
        gh_bin, "workflow", "run", workflow,
        "-R", repo,
        "--ref", ref,
        "-f", f"problem={problem}",
        "-f", f"shards={shards}",
        "-f", f"agents_per_shard={agents_per_shard}",
    ]
    p = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
    return {
        "ok": p.returncode == 0,
        "total_agents": shards * agents_per_shard,
        "shards": shards,
        "agents_per_shard": agents_per_shard,
        "repo": repo,
        "workflow": workflow,
        "stdout": p.stdout.strip(),
        "stderr": p.stderr.strip(),
    }
