# gidora

Sovereign issue tracker integration pack for **Gidora** (the Apache-2.0 clean-room
Jira Cloud REST-compatible issue tracker from the [OccupySaaS](https://occupysaas.com)
community at [github.com/occupysaas/gidora](https://github.com/occupysaas/gidora)),
wired to **ZeroAuthy 1.0 OIDC** and **openAW Spaces**.

**This pack is not Gidora.** It records how to run the pinned upstream image and
provides four stdlib-only agent tools. It never vendors upstream binaries or claims
hosting/trademark rights.

## Upstream Image & Configuration

- **Source & docs:** <https://github.com/occupysaas/gidora> (Apache-2.0)
- **Pinned 0.1.0-rc1 digest:**
  `ghcr.io/occupysaas/gidora:sha256-4c819953a3aef65f2ffcd8b9b8f7db86c7bb75e28e2d7cb5575233232281fc5e`
- **Container port:** `:8080` (`GIDORA_ADDR=:8080`)
- **Required environment:**
  - `GIDORA_DATABASE_URL` — PostgreSQL DSN (e.g. `postgres://gidora:<pw>@postgres:5432/gidora`)
  - `GIDORA_URL` — Public HTTPS origin (e.g. `https://gidora.example.com`)
- **ZeroAuthy OIDC SSO** ([upstream guide](https://github.com/occupysaas/gidora/blob/main/docs/single-sign-on.md)):
  - Callback URL: `https://<gidora-host>/rest/gidora/1/oidc/callback`
  - `GIDORA_OIDC_ISSUER` — ZeroAuthy tenant issuer URL **with trailing slash**
  - `GIDORA_OIDC_CLIENT_ID`, `GIDORA_OIDC_CLIENT_SECRET`, `GIDORA_OIDC_NAME`

## Included Agent Tools (v0.1.0, stdlib-only)

1. **`gidora_list_issues`** — Lists and filters issues from the `0600` local sovereign
   ledger (`~/.aither/gidora/gidora_issues.json`), or queries a live HTTPS Gidora
   instance (`/rest/api/3/search`).
2. **`gidora_issue_draft`** — Creates or updates an issue behind a **fail-closed
   Decision Card gate** (`approved=True` + `decision_card_id`).
3. **`gidora_verify_webhook_signature`** — Constant-time HMAC-SHA256 verification for
   `X-Gidora-Signature` (`sha256=<hex>`), wire-compatible with
   `cloudflare/openaw-app/src/workspace-gidora.js`. Never echoes secrets.
4. **`gidora_quadlet_render`** — Renders a secret-free deployment bundle
   (`aither-gidora.container`, `aither-gidora.env.example`, `zeroauthy-oidc.json`,
   `tunnel-routes.snippet.yaml`).

## Validation & Tests

```bash
adk pack validate --first-party ./awpack/packs/gidora
pytest ./awpack/packs/gidora/tests
```
