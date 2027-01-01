# Hydra Autonomous Triage & Fix Loop (`hydra-triage`)

First-party [awdk](https://pypi.org/project/awdk/) tool pack exposing the canonical
**Hydra Autonomous Triage & Fix Loop** from
`AitherOS/lib/orchestration/hydra_ops_orchestrator.py`.

## Paths

- **Path A (`security@` -> Servidora)**: Ingest Servidora security incident ->
  untrusted-input quarantine & structured extraction -> isolated sandbox reproduction ->
  create/link Gidora bug -> `fusion_run(preset="sovereign")` patch + regression test + PR ->
  `awzeal_microsec` + Ignis verification gate -> mandatory `T2` `awdesk` Decision Card
  before any `prod` merge/deploy.
- **Path B (`support@` -> Greetwell)**: Ingest Greetwell support conversation ->
  untrusted-input quarantine -> Sophidora KB / DataWell lookup -> draft customer reply
  behind a Decision Card (if known issue) **or** escalate verified bugs through Gidora ->
  `fusion_run(preset="sovereign")` PR -> `awzeal_microsec` + Ignis gate -> mandatory `T2`
  Decision Card.

## Tools (5)

| Tool | Purpose | Gate |
|------|---------|------|
| `hydra_triage_security_incident` | Run Path A (`security@` -> Servidora -> Gidora -> Fusion PR -> MicroSec + Ignis -> T2 Decision Card) | Quarantine + Allowlist + MicroSec + T2 Decision Card |
| `hydra_triage_support_conversation` | Run Path B (`support@` -> Greetwell -> Sophidora/DataWell KB or Gidora + Fusion PR -> Decision Card) | Quarantine + Allowlist + MicroSec + Decision Card |
| `hydra_triage_decide` | Human operator approve/reject on an open triage Decision Card with SHA-256 receipt sealing | Named human actor + MicroSec `ALLOW` + Ignis pass |
| `hydra_triage_list_runs` | Inspect triage runs, stage timelines, quarantine audit, and receipt integrity | Read-only |
| `hydra_triage_quarantine_check` | Dry-run untrusted-input quarantine, prompt-injection scan, and SSRF URL check | Read-only |

## Security Invariants

- **Never auto-deploys to `prod` from an external email**: Every code-changing run stops at
  an `awdesk` `T2` Decision Card (`prod_deployed=False`, `allow_prod_autodeploy=False`).
- **Prompt-injection isolation**: Untrusted email text is quarantined as data-only and cannot
  override `target_repo`, switch Fusion off `preset="sovereign"`, bypass `awzeal_microsec`
  or Ignis, or auto-approve Decision Cards.
- **SSRF fail-closed**: Optional upstream URLs and embedded email links are validated via
  `validate_upstream_url` (HTTPS-only, private/loopback/CGNAT/link-local/metadata blocked).
- **0600 local state & SHA-256 receipts**: State persists to `0600` files (`0700` parent)
  with tamper-evident `.anb`-compatible SHA-256 receipts.

## Validate & Dev-Load

```bash
adk pack validate --first-party ./awpack/packs/hydra-triage
adk pack dev ./awpack/packs/hydra-triage
```
