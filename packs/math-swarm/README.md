# math-swarm

Kernel-verified evolutionary math swarm for `awdk`: fans out candidate proofs, definitions, and witnesses across local `awzeal`, remote GPU nodes, GitHub Actions matrix shards, and AWS Lambda workers, gated by mechanical verifiers (Lean 4 kernel, Z3 SMT, SymPy).

## Tools

- `math_swarm_status` — inspect Lean 4, Z3, SymPy, local `awzeal` (`:8126`), remote GPU nodes, AWS CLI, and GitHub Actions readiness
- `math_swarm_verify_lean` — verify Lean 4 theorems against the Lean 4 kernel (rejects `sorry`/`admit`/`axiom`)
- `math_swarm_verify_witness` — mechanically verify `abc`-conjecture triples, Z3 SMT2 formulas, or Ramsey witnesses
- `math_swarm_run` — run verified evolutionary math search with JSONL survival ledger
- `math_swarm_dispatch_cloud` — dispatch verification shards to GitHub Actions or AWS Lambda

## Install

```bash
adk pack build ./awpack/packs/math-swarm -o ./dist
adk pack install ./dist/math-swarm-0.1.0.tar.gz
adk pack enable math-swarm
```

## Licence

`Apache-2.0` (`tier: free`).
