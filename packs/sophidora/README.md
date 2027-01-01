# sophidora

Sovereign team wiki integration pack for **Sophidora** (the Apache-2.0
clean-room Confluence-compatible wiki from the
[OccupySaaS](https://occupysaas.com) community at
[github.com/occupysaas/sophidora](https://github.com/occupysaas/sophidora)),
wired to **ZeroAuthy OIDC**, **AitherStrata S3 attachments**, **Servidora ITSM**,
and **openAW Spaces**.

**This pack is not Sophidora.** It documents how to run the upstream image/source
and provides seven stdlib-only agent tools. It never vendors upstream binaries or
claims hosting/trademark rights.

## Upstream Configuration

- **Source & docs:** <https://github.com/occupysaas/sophidora> (Apache-2.0)
- **Container port:** `:8080` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`)
- **Database:** PostgreSQL 18 (`SOPHIDORA_DATABASE_URL`)
- **ZeroAuthy OIDC SSO:**
  - Callback URL: `https://<sophidora-host>/api/sophidora/1/oidc/callback`
  - `SOPHIDORA_URL` — Public HTTPS origin
  - `SOPHIDORA_OIDC_ISSUER` — ZeroAuthy issuer URL with trailing slash
  - `SOPHIDORA_OIDC_CLIENT_ID`, `SOPHIDORA_OIDC_CLIENT_SECRET`, `SOPHIDORA_OIDC_NAME`
- **Health endpoint:** `GET /healthz`

## Included Agent Tools (v0.1.0, stdlib-only)

1. **`sophidora_list_pages`** — Lists pages from live Sophidora API or the `0600`
   local sovereign drafts ledger (`~/.aither/wiki/sophidora_drafts.jsonl`).
2. **`sophidora_page_draft`** — Drafts and records a wiki page behind an explicit
   Decision Card gate (`decision_card_approved=True`).
3. **`sophidora_list_spaces`** — Lists active wiki spaces via
   `/wiki/api/v2/spaces` or the `0600` local sovereign ledger
   (`~/.aither/sophidora/sophidora_wiki.json`).
4. **`sophidora_search_articles`** — Searches pages via
   `/api/sophidora/1/search` with automatic 404 fallback to
   `/wiki/api/v2/pages` + title token scoring (matching Servidora's native
   Sophidora client), plus optional `/rest/api/content` (`api_compat="rest_v1"`).
5. **`sophidora_get_article`** — Reads a single article by ID via
   `/wiki/api/v2/pages/{id}` (or `/rest/api/content/{id}`).
6. **`sophidora_article_upsert`** — Creates (`POST /wiki/api/v2/pages`) or
   updates (`PUT /wiki/api/v2/pages/{id}`) articles behind a **fail-closed
   Decision Card gate** (`approved=True` + `decision_card_id`).
7. **`sophidora_quadlet_render`** — Renders a secret-free deployment bundle
   (`aither-sophidora.container`, `aither-sophidora.env.example`,
   `zeroauthy-oidc.json`, `tunnel-routes.snippet.yaml`).

## Validation & Tests

```bash
adk pack validate --first-party ./awpack/packs/sophidora
pytest ./awpack/packs/sophidora/tests
```
