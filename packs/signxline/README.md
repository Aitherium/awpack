# signxline

Sovereign e-signature integration pack for **sign-x-line** wired to **ZeroAuthy OIDC**, **openAW Spaces**, and **SalesCompel CRM**.

**Licence:** Apache-2.0 (first-party integration pack; never vendors upstream binaries or claims hosting/trademark rights).

## Agent Tools (v0.1.0)

Zero external dependencies (Python stdlib only):

- **`signx_envelope_draft`** — Draft or update an e-signature envelope (optionally linked to a SalesCompel CRM deal ID and PDF SHA-256 digest) behind a **fail-closed Decision Card write gate** backed by a `0600` local sovereign ledger (`~/.aither/signx/signx_envelopes.json`).
- **`signx_verify_webhook_signature`** — Constant-time HMAC-SHA256 verification for `X-SignX-Signature` / `X-Webhook-Signature` (`sha256=<hex>`) wire-compatible with `awdiscourse.signx` and `openaw-app/src/workspace-signx.js`. Never echoes secrets in output.
- **`signx_quadlet_render`** — Renders a complete sovereign deployment bundle with zero hardcoded secrets:
  - `aither-signxline.container` (Podman Quadlet on `aither-network.network`, `Slice=aither.slice`)
  - `aither-signxline.env.example` (placeholder secret store references)
  - `zeroauthy-oidc.json` (ZeroAuthy OIDC RP settings using `https://doikayt.org/claims/roles`)
  - `tunnel-routes.snippet.yaml` (Cloudflare Tunnel route snippet for `signx.aitherium.com` matching `AitherOS/config/tunnel-routes.yaml`)

## Wire Compatibility

- **Signature headers:** `X-SignX-Signature` or `X-Webhook-Signature` (`sha256=<lowercase hex>`).
- **ZeroAuthy OIDC roles claim:** `https://doikayt.org/claims/roles`.
- **openAW Webhook target:** `POST https://www.openaw.org/api/projects/<slug>/integrations/signx/webhook` (posts verified `signx_receipt` embeds and optionally auto-advances linked SalesCompel deals to `closed_won`).

## Validation & Tests

```bash
adk pack validate ./awpack/packs/signxline
pytest ./awpack/packs/signxline/tests
```
