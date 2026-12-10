"""AWS Lambda distributed math-swarm verifier worker.

Deployable as a Python 3.11 Lambda function (stateless, scales to 1,000+
concurrent shards) to mechanically verify abc triples, Ramsey colorings, or
Z3 SMT2 candidates without touching GPU memory.
"""
from __future__ import annotations

import json
from typing import Any, Dict

from engine import run_abc_swarm
from verifiers import verify_abc_triple, verify_ramsey_coloring, verify_z3_smt2


def handler(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
    body = event if isinstance(event, dict) else json.loads(event)
    mode = body.get("mode", "abc_shard")

    if mode == "abc_shard":
        return run_abc_swarm(
            num_agents=int(body.get("num_agents", 5000)),
            seed=int(body.get("seed", 42)),
            min_quality=float(body.get("min_quality", 1.25)),
            workers=int(body.get("workers", 2)),
        )
    if mode == "verify_batch":
        kind = body.get("kind", "abc")
        items = body.get("items", [])
        survivors = []
        for item in items:
            if kind == "abc":
                r = verify_abc_triple(int(item["a"]), int(item["b"]), int(item["c"]))
            elif kind == "z3":
                r = verify_z3_smt2(str(item["smt2"]), timeout_ms=int(item.get("timeout_ms", 2000)))
            elif kind == "ramsey":
                r = verify_ramsey_coloring(int(item["n"]), int(item["k"]), list(item["adj_upper"]))
            else:
                r = {"ok": False, "verified": False, "error": f"unknown kind {kind}"}
            if r.get("verified"):
                survivors.append(r)
        return {
            "ok": True,
            "evaluated": len(items),
            "survivors_count": len(survivors),
            "survivors": survivors[:100],
        }
    return {"ok": False, "error": f"unknown mode: {mode}"}
