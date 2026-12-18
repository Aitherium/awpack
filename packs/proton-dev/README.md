# proton-dev — Proton for Developers Agent Pack

First-party `awpack` / `awdk` tool pack integrating the **Proton for Developers** stack (Proton Pass CLI, Proton Drive CLI, third-jurisdiction RKE004/SK004 escrow gates, and Swiss zero-training Proton Lumo API) into AitherOS agents.

## Tools (9)

| Tool | Purpose |
|---|---|
| `proton_pass_status` | Non-secret `pass-cli` binary, session, vault, separation-of-duties, and agent PAT expiry health |
| `proton_pass_list` | List vaults or safe item metadata (never passes `--show-secrets`, never returns passwords/hidden fields) |
| `proton_pass_get_secret` | Fetch one `pass://<vault>/<item>/<field>` with mandatory `reason` (`<=300` chars -> `PROTON_PASS_AGENT_REASON`); **hard-refuses** `Aither-Breakglass` / `PROTON_PASS_BREAKGLASS_VAULT` |
| `proton_pass_mirror_sync` | Invoke `adk.sync.targets.sync_targets` (`dry_run=True` default) returning redacted summary JSON only |
| `proton_pass_agent_audit` | Inspect `pass-cli agent monitor` E2EE audit entries for an AI agent (default: `aither-secrets-mirror`) |
| `proton_drive_list` | List Proton Drive files/folders via native `proton-drive filesystem list <path> --json` |
| `proton_drive_upload` | Upload to Proton Drive with `--folder-conflict-strategy merge --file-conflict-strategy create-new-revision --json` |
| `proton_escrow_status` | Run non-destructive live `RKE004` (Drive) + `SK004` (Pass signing keys) SHA-256 verification |
| `proton_lumo_chat` | Call Swiss zero-training Proton Lumo API (`https://lumo-api.proton.me/v1/chat/completions`, fails soft if `LUMO_API_KEY` is unset) |

## Install & Verify

```bash
adk pack validate ./awpack/packs/proton-dev
adk pack dev ./awpack/packs/proton-dev
adk pack build ./awpack/packs/proton-dev -o /tmp/proton-dev-dist
adk pack install /tmp/proton-dev-dist/proton-dev-0.1.0.tar.gz
adk pack enable proton-dev
adk tools list
```

## Separation of Duties & Security Rules

- **Distinct vaults**: Automated secret mirroring targets `AitherSecrets-Mirror` (`PROTON_PASS_MIRROR_VAULT`). Human-only break-glass root material (`ROOT_KEY_ESCROW_PASSPHRASE`, `AWSEAL_SIGNING_KEY`) stays exclusively in `Aither-Breakglass` (`PROTON_PASS_BREAKGLASS_VAULT`).
- **Hard break-glass refusal**: `proton_pass_get_secret` refuses reads against `Aither-Breakglass` (and any vault named by `PROTON_PASS_BREAKGLASS_VAULT`, including share-ID aliases).
- **Audited reads**: Every `proton_pass_get_secret` call requires a non-empty `reason` (`<= 300` chars), passed strictly via `PROTON_PASS_AGENT_REASON` env and never on CLI `argv`.
- **Zero argv secrets**: PAT tokens, encryption keys, and secret values never appear on subprocess command lines or in tool output logs.
- **Headless Drive store**: `proton_drive_list`, `proton_drive_upload`, and `proton_escrow_status` default `PROTON_DRIVE_CREDENTIALS_STORE=pass` when unset.

## Environment Variables

- `PROTON_PASS_MIRROR_VAULT` (default: `AitherSecrets-Mirror`)
- `PROTON_PASS_BREAKGLASS_VAULT` (default: `Aither-Breakglass`)
- `PROTON_DRIVE_CREDENTIALS_STORE` (default: `pass` when unset)
- `LUMO_API_KEY` (optional; required only for `proton_lumo_chat`, fails soft when unset)

License: Apache-2.0
