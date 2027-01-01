# Hydra Autonomous Ops Autopilot (`hydra-autopilot`)

First-party [awdk](https://pypi.org/project/awdk/) tool pack for the **Autonomous AI Ops Layer (`HydraOpsOrchestrator`)** across all 10 Occupy Hydra heads (`salescompel`, `signxline`, `serenehr`, `servidora`, `sophidora`, `gidora`, `whisperwell`, `greetwell`, `zeroauthy`, `microsec`).

## Tools (6 stdlib-only)

| Tool | Purpose | Gate |
|------|---------|------|
| `hydra_morning_brief` | 60-second digest of `T1` batch, urgent `T2` cards, overnight `T0` receipts, and Earned Autonomy prompts | Read-only |
| `hydra_dispatch_event` | HMAC-SHA256 + timestamp-replay-verified event ingress, idempotency dedup, and trust-tier routing | Fail-closed HMAC + Decision Card |
| `hydra_trust_policy` | View or update per-workspace playbook trust tiers (`T0`/`T1`/`T2`) while enforcing hard `T2` floors | Decision Card on `set` |
| `hydra_execute_playbook` | Plan and execute any of the 5 cross-app playbooks with SHA-256 `.anb`-compatible receipts | Fail-closed Decision Card for `T1`/`T2` |
| `hydra_rollback_receipt` | Verify receipt SHA-256 integrity and execute structured rollback descriptors | Fail-closed Decision Card |
| `hydra_earned_autonomy_report` | Report untouched approval rates (`>= 30` runs & `>= 95%` untouched) and hard `T2` floor status | Read-only |

## Security Invariants

- **Zero external dependencies**: Python standard library only.
- **0600 local state storage**: `~/.aither/hydra_autopilot/state.json` (parent `0700`, file `0600`).
- **Hard `T2` safety floors**: `terminate_kill_switch` and `cve_to_patch` never downgrade below `T2` and never auto-promote.
- **Surprise escalation**: `world_model_surprise >= 0.7` automatically escalates `T0`/`T1` playbooks to `T2`.
- **Constant-time HMAC + finite timestamp guard**: No untimestamped plain-HMAC fallthrough when a timestamp is present.

## Validate & Dev-Load

```bash
adk pack validate --first-party ./awpack/packs/hydra-autopilot
adk pack dev ./awpack/packs/hydra-autopilot
```
