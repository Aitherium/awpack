---
name: awzeal-microsec-playbook
description: >-
  Autonomous zero-to-verified setup playbook for deploying the zero-libc Awzeal
  MicroSec runtime (13,466 B wasm32 / 14,856 B static x86_64 ELF), AitherThreatFeed
  (:8240) 3-hour Autonomous SOC, awpatch/awpack signed endpoint patch rollout,
  local AitherZeal inference lanes, ShadowBroker OSINT swarm, and B2-gated
  Hugging Face release staging. Activate whenever bootstrapping, verifying, or
  staging the Awzeal MicroSec stack via the microsec_playbook and awpatch awpacks.
---

# Awzeal MicroSec Autonomous Setup Playbook

This portable Agent Skill pairs with the official **`microsec_playbook`** and **`awpatch`**
`awpack` ToolPacks so any coding or ops agent (Antigravity, Claude Code, Codex, `adk`,
or `awsh`) can take a host from zero to a cryptographically verified zero-libc security
stack without hand-rolled install scripts.

## Prerequisites & Pack Install

Install and enable both official tool packs through the native `adk pack` lifecycle:

```bash
# 1. Install the awpatch brick (CLI + Python engine)
pip install awpatch  # or from a local brick checkout

# 2. Validate, load-test, build, sign, verify, install, and enable both official awpacks
adk pack validate packs/awpatch
adk pack validate packs/microsec_playbook
adk pack build packs/awpatch -o /var/lib/aither/awpack/bundles
adk pack build packs/microsec_playbook -o /var/lib/aither/awpack/bundles
adk pack install /var/lib/aither/awpack/bundles/awpatch-0.1.0.tar.gz
adk pack install /var/lib/aither/awpack/bundles/microsec_playbook-0.2.1.tar.gz
adk pack enable awpatch
adk pack enable microsec_playbook
adk pack list | grep -E "awpatch|microsec_playbook"
```

## Five-Phase Autonomous Execution Playbook

Run the phases in strict order. Every phase is idempotent and fails closed on
cryptographic, binary-header, or approval-gate violations.

### Phase 1: Preflight Audit (`microsec_playbook_preflight` — v0.2.1 Honest Degraded-Lane Reporting)

Call `microsec_playbook_preflight()` (read-only) to audit:
- Local and configured remote AitherMesh inference lanes (loopback `:8126` default + optional `AITHER_MICROSEC_LLM_LANES`) with per-lane `latency_ms` and explicit `primary_remote` vs `local_failover` role classification. **Honesty invariant (v0.2.0+):** preflight NEVER returns `ok: true, gaps: []` when configured primary remote lanes are dead — it surfaces `degraded: true`, `spark_primary_ok: false`, `failover_active: true`, `down_lanes`, `warnings`, and `gaps`.
- Freestanding compiler toolchain (`clang`, `wasm-ld`, `node`) and canonical `awzeal_microsec.c`
- Installed `/usr/local/bin/awzeal_microsec` ELF64 static headers (`PT_INTERP` and `PT_DYNAMIC` absent)
- Live `:8240` `AitherThreatFeed` (`/agents/microsec-soc-sweep/patches/signed`, `/deployments`)
- Active `awrise` 3-hour HTTP wake (`aither-threat-microsec-soc-sweep`)
- Canonical `awseal verify /etc/aither/microsec-rules` status
- Installed `awpatch` brick/pack and ShadowBroker `GET /api/microsec/status`

Resolve any reported item in `gaps` before proceeding to Phase 2.

### Phase 2: Build & Verify Zero-Libc Runtime (`microsec_playbook_build_runtime`)

Call `microsec_playbook_build_runtime(install_elf=True)` to compile both targets from
the single zero-libc C source (`awzeal_microsec.c`):
- **Static x86_64 ELF (`14,856 B`, 0 shared libraries, SysV 16-byte aligned `_start`):**
  `clang -Os -ffreestanding -fno-builtin -nostdlib -static -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,--strip-all -Wl,--build-id=none awzeal_microsec.c -o awzeal_microsec`
- **Freestanding WASM32 (`13,466 B`, 3-page linear memory):**
  `clang --target=wasm32 -Os -ffreestanding -fno-builtin -nostdlib -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all awzeal_microsec.c -o awzeal_microsec.wasm`

Hard pass gates checked automatically by the tool:
1. `elf.elf64_static_zero_libc == true` (`has_pt_interp == false`, `has_pt_dynamic == false`)
2. `wasm.wasm_magic_ok == true` (`\x00asm\x01\x00\x00\x00`)
3. `parity.python_sha256_match == true` and `parity.elf_wasm_match == true` (in-binary FIPS-180-4 SHA-256 `proof_sha256` and `mem_chain_sha256` match Python `hashlib` bit for bit across ELF and WASM32).

### Phase 3: Bootstrap Autonomous SOC (`microsec_playbook_bootstrap_soc`)

1. Run read-only first: `microsec_playbook_bootstrap_soc(apply_changes=False)`.
2. If the `awrise` 3-hour HTTP wake (`aither-threat-microsec-soc-sweep`) or `awpatch`
   pack is missing, converge idempotently with `microsec_playbook_bootstrap_soc(apply_changes=True)`.
3. Verify `awpatch` operations directly:
   - `awpatch_verify()` confirms Ed25519 signature + `RED->PATCH->GREEN` receipts on `:8240`
   - `awpatch_status()` confirms `mode` (`audit` vs `enforce`), active rule count, and per-host convergence
   - `awpatch_export_awpack(output_dir="/var/lib/aither/awpack/bundles")` packages verified rules into a signed `.awpack` + `awpack` `repo-index.json` for fleet endpoints.

**Hard `prod` safety invariant:** `prod` hosts (e.g., `AITHER_PROD_TARGET` / `prod-host`, `approval_required: true`)
are NEVER mutated autonomously. Promotion to `prod` requires explicit `include_prod=True`,
`prod_approved=True`, and a human `awdesk` Decision Card ID (`approval_card_id`) via `awpatch_apply`.

### Phase 4: Adversarial E2E Verification (`microsec_playbook_verify_e2e`)

Call `microsec_playbook_verify_e2e()` and require `ok == true` across all 6 gates:
1. **ELF Triage + Merkle Root:** Live execution of `/usr/local/bin/awzeal_microsec` on 3 adversarial threats with independent Python SHA-256 verification and Merkle root.
2. **Canonical Sealed Directory Integrity:** `awseal verify /etc/aither/microsec-rules --key <pubkey>` exits `0` with `signature_ok=true`, `content_ok=true`, `key_trusted=true`, and **empty diff** (unsealed runtime mode MUST live outside the sealed dir at sibling `/etc/aither/microsec-rules.mode.json`).
3. **1-Byte Tamper Fail-Closed:** Mutating 1 byte in `files_raw` AND flipping 1 hex nibble in `awseal.signature` on the live `:8240` bundle BOTH fail closed (`ok == false`).
4. **Prod Guard Fail-Closed:** `prod-host` (or `AITHER_PROD_TARGET`) without approval card returns `status == "awaiting_prod_approval"`.
5. **Optional ShadowBroker Remote Check:** When `AITHER_SHADOWBROKER_URL` (or `shadowbroker_url`) is configured, `GET $AITHER_SHADOWBROKER_URL/api/microsec/status` returns HTTP `200` with `elf_static_zero_libc == true`; when unset, skipped cleanly for local E2E runs.
6. **Live Tier-2 Inference Health & Latency Gate (Gate 6):** Probes configured primary remote lanes (`AITHER_MICROSEC_LLM_LANES`) and local `:8126` `/health` + `/v1/models` plus executes a timed `/v1/chat/completions` probe (`max_tokens=8`, `enable_thinking=False`, `X-Priority: critical`). NEVER reports `ok: true` with empty gaps when configured primary remote lanes are dead (`degraded: true` and explicit `warnings`/`gaps` are surfaced; pass `require_spark_primary=False` only to explicitly assert healthy failover latency while keeping `degraded: true` visible).

### Phase 5: Hugging Face Release Staging & B2 Gate (`microsec_playbook_stage_hf`)

Call `microsec_playbook_stage_hf(staging_dir="<path>", execute_upload=False)` to verify:
- Required release files exist (`README.md`, `ANNOUNCEMENT_POST.md`, `release_manifest.json`, `SKILL.md`)
- Valid Hugging Face YAML frontmatter (`license`, `tags`) and mandatory single-agent `B=1` decode TPS + `TTFT` latency disclosures
- Exact local byte sizes (`stat`) and SHA-256 hashes match every artifact declared in `release_manifest.json`
- Zero secret-shaped tokens or private keys exist anywhere in the staging tree
- **Fail-closed B2 Gate:** `execute_upload=True` is refused unless `b2_approved=True`, a human Decision Card `approval_card_id` (`adk decide ask`), and `confirm_public_upload="PUBLISH_TO_HUGGINGFACE"` are all explicitly supplied.

## Live Reference Surfaces & Benchmarks

- **Swarm100K (105,000 Isolated Zero-Libc Agents, 4 Planes):** [swarm100k.agentvs.ai](https://swarm100k.agentvs.ai/) · [Public 50-Shard GHA #49527253768](https://github.com/Aitherium/awrun/actions/runs/49527253768)
- **Reproducible 7-Pillar Head-to-Head Benchmark (`Z1` vs `B1` vs `B2`):** [agentvs.ai/secbench](https://agentvs.ai/secbench)
- **Swarm10K Receipts Explorer & White-Label Microsite:** [swarm10k.agentvs.ai](https://swarm10k.agentvs.ai/) · [swarm10k.a30.run](https://swarm10k.a30.run/) · [a30.sh/microsec](https://a30.sh/microsec)
- **Optional ShadowBroker OSINT Swarm:** Configure via `AITHER_SHADOWBROKER_URL` when running against a hosted ShadowBroker instance
- **Hugging Face Runtime, 11,068 Receipts Dataset & Flagship 128E Model:** [Aitherium/awzeal-microsec](https://huggingface.co/Aitherium/awzeal-microsec) · [Aitherium/awzeal-microsec-11068-receipts](https://huggingface.co/datasets/Aitherium/awzeal-microsec-11068-receipts) · [Aitherium/AitherZeal-35B-v2-PTQ1_0-MoTE](https://huggingface.co/Aitherium/AitherZeal-35B-v2-PTQ1_0-MoTE)
- **Open-Source Packs, Runner & OEM Swarm CI:** [Aitherium/awpack](https://github.com/Aitherium/awpack) · [Aitherium/awrun](https://github.com/Aitherium/awrun) · [Aitherium/awnix GHA #49527733426](https://github.com/Aitherium/awnix/actions/runs/49527733426)

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `awseal verify /etc/aither/microsec-rules` reports `diff.added: ["mode.json"]` | Unsealed runtime metadata written inside the sealed policy dir | Move runtime mode/state to sibling `/etc/aither/microsec-rules.mode.json` and re-deploy via `:8240` or `awpatch_apply` |
| `adk pack validate` fails with `PKA003` or `PKA008` | Reserved namespace (`aither`/`adk`/`awdk`) or secret-shaped literal | Use non-reserved pack ID (`awpatch`, `microsec_playbook`) and move all credentials to env/vault |
| `microsec_playbook_build_runtime` fails on `wasm32` | `wasm-ld` (`lld`) package missing | Install `lld` / `clang` and re-run `microsec_playbook_build_runtime` |
| `awpatch_apply` returns `awaiting_prod_approval` | `prod` target (`prod-host`) requested without human Decision Card | Raise a Decision Card (`adk decide ask`) and re-run with `include_prod=True, prod_approved=True, approval_card_id="<id>"` |
| `microsec_playbook_stage_hf` returns `blocked_b2_approval_required` | Public HF upload attempted without B2 sign-off | Keep `execute_upload=False` during staging and obtain explicit B2 Decision Card approval before publishing |
