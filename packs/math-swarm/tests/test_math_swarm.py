import importlib.util
import os
import shutil
import sys

import pytest

PACK_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PACK_DIR not in sys.path:
    sys.path.insert(0, PACK_DIR)

from engine import run_abc_swarm
from lambda_worker import handler as lambda_handler
from verifiers import verify_abc_triple, verify_lean4, verify_ramsey_coloring, verify_z3_smt2

HAS_LEAN = shutil.which("lean") is not None
HAS_Z3 = shutil.which("z3") is not None or importlib.util.find_spec("z3") is not None


@pytest.mark.skipif(not HAS_LEAN, reason="lean binary not installed in this environment")
def test_lean4_valid_proof_passes():
    code = """
theorem add_zero_right (n : Nat) : n + 0 = n := by
  rfl
"""
    res = verify_lean4(code)
    assert res["ok"] is True
    assert res["verified"] is True


def test_lean4_rejects_sorry():
    code = """
theorem fake_rh : 1 = 2 := by
  sorry
"""
    res = verify_lean4(code)
    assert res["verified"] is False
    assert "forbidden_token" in res.get("rejected_reason", "")


@pytest.mark.skipif(not HAS_LEAN, reason="lean binary not installed in this environment")
def test_lean4_rejects_invalid_proof():
    code = """
theorem bogus : 1 = 2 := by
  rfl
"""
    res = verify_lean4(code)
    assert res["ok"] is True
    assert res["verified"] is False
    assert len(res["errors"]) > 0


def test_abc_reyssat_world_record_triple():
    # 2 + 3^10 * 109 = 23^5 (Reyssat, q = 1.62991...)
    a = 2
    b = (3 ** 10) * 109
    c = 23 ** 5
    res = verify_abc_triple(a, b, c)
    assert res["verified"] is True
    assert abs(res["quality"] - 1.629912) < 1e-4
    assert res["is_high_quality"] is True


@pytest.mark.skipif(not HAS_Z3, reason="z3 binary/package not installed in this environment")
def test_z3_proves_unsat_and_finds_sat():
    unsat_smt = "(declare-const x Int)(assert (> x 0))(assert (< x 0))"
    assert verify_z3_smt2(unsat_smt)["status"] == "unsat"
    sat_smt = "(declare-const x Int)(assert (= (* x x) 49))(assert (> x 0))"
    r = verify_z3_smt2(sat_smt)
    assert r["status"] == "sat"
    assert "7" in (r["model"] or "")


def test_ramsey_r33_coloring_k5():
    # C5 coloring of K5 has 0 monochromatic K3s (proves R(3,3) > 5)
    # Edges of K5: (0,1),(0,2),(0,3),(0,4),(1,2),(1,3),(1,4),(2,3),(2,4),(3,4)
    # Cycle 0-1-2-3-4-0 colored 1, chords colored 0
    c5 = [1, 0, 0, 1, 1, 0, 0, 1, 0, 1]
    res = verify_ramsey_coloring(5, 3, c5)
    assert res["verified"] is True
    assert res["monochromatic_cliques"] == 0


def test_lambda_worker_abc_shard():
    res = lambda_handler({"mode": "abc_shard", "num_agents": 1000, "seed": 7, "min_quality": 1.15, "workers": 2})
    assert res["ok"] is True
    assert res["agents_evaluated"] == 1000
    assert res["hits_above_threshold"] >= 1


def test_abc_swarm_local_run(tmp_path):
    ledger = str(tmp_path / "abc.jsonl")
    res = run_abc_swarm(num_agents=2000, seed=1337, min_quality=1.15, workers=4, ledger_path=ledger)
    assert res["ok"] is True
    assert res["agents_evaluated"] == 2000
    assert res["hits_above_threshold"] >= 1
    assert os.path.isfile(ledger)
