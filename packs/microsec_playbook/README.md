# microsec_playbook ToolPack

Official `awpack` ToolPack and declarative playbook (`playbook.yaml` + bundled
`SKILL.md`) for taking any host from zero to a fully verified Zero-Libc Awzeal
MicroSec + Autonomous SOC (`:8240`) + `awpatch`/`awpack` + Local `AitherZeal` +
ShadowBroker stack autonomously.

## Tools

| Tool | Purpose |
|---|---|
| `microsec_playbook_preflight` | Audits local (`:8126`) and configured remote inference lanes (`AITHER_MICROSEC_LLM_LANES`), `clang`/`wasm-ld`, zero-libc ELF, `:8240`, `awrise`, `awseal`, `awpatch`, and optional ShadowBroker (`AITHER_SHADOWBROKER_URL`) |
| `microsec_playbook_build_runtime` | Compiles freestanding zero-libc static ELF (`14,856 B`) & `wasm32` (`13,466 B`), verifies `PT_INTERP`/`PT_DYNAMIC` absent and bit-exact FIPS-180-4 SHA-256 parity |
| `microsec_playbook_bootstrap_soc` | Idempotently verifies/configures `:8240` sweep lane, `awrise` 3h HTTP wake, `awpatch` pack, `awseal` key & policy verification, and optional ShadowBroker sync (never mutates `prod`) |
| `microsec_playbook_verify_e2e` | Runs live ELF triage + Merkle root, canonical `awseal verify /etc/aither/microsec-rules`, 1-byte tamper fail-closed check, `prod-host` approval guard, and optional ShadowBroker `200` check |
| `microsec_playbook_stage_hf` | Validates Hugging Face staging directory (exact byte/SHA-256 checks, `B=1` TPS/TTFT fields, secret scan) and enforces the fail-closed B2 approval gate |

## Lifecycle

```bash
adk pack validate packs/microsec_playbook
adk pack dev packs/microsec_playbook
adk pack build packs/microsec_playbook
adk pack install packs/microsec_playbook/dist/microsec_playbook-0.2.1.tar.gz
adk pack enable microsec_playbook
```
