# awpatch ToolPack

Official `awpack` tool pack exposing cryptographically verified security-patch
operations to Aither, Atlas, Demi, Ignis, and `awdiscord`.

## Tools

| Tool | Purpose |
|---|---|
| `awpatch_verify` | Fail-closed `awseal` Ed25519 + SHA-256 `tree_digest` + `RED->PATCH->GREEN` proof verifier (live `:8240`, dir, JSON, or `.awpack`) |
| `awpatch_status` | Live active deployed patches, signer pubkey, mode (`audit`/`enforce`), rollback snapshots, and per-host convergence state |
| `awpatch_apply` | Verifies Ed25519 + proofs first, enforces `approval_required: true` on `prod` (`prod-node-01`), and deploys via `:8240` `/deploy` or atomic local policy store |
| `awpatch_rollback` | Re-verifies snapshot Ed25519 seal and restores the previous rule snapshot atomically with receipt |
| `awpatch_export_awpack` | Exports verified patches into a reproducible PKA001-PKA009-clean `.awpack` bundle + `.sha256` + Ed25519 `.sig` + optional `awpack` signed `repo-index.json` |

## Lifecycle

```bash
adk pack validate packs/awpatch
adk pack dev packs/awpatch
adk pack build packs/awpatch
adk pack install packs/awpatch/dist/awpatch-0.1.0.tar.gz
adk pack enable awpatch
```
