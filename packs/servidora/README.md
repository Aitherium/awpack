# servidora

Sovereign IT Service Management (ITSM) integration pack for **Servidora** (the
Apache-2.0 clean-room ServiceNow-compatible service desk from the
[OccupySaaS](https://occupysaas.com) community at
[github.com/occupysaas/servidora](https://github.com/occupysaas/servidora)),
wired to **ZeroAuthy OIDC**, **Gidora** issue escalation, **Sophidora Wiki**
knowledge base, and **openAW Spaces**.

**This pack is not Servidora.** It documents how to run the upstream image/source
and provides seven stdlib-only agent tools. It never vendors upstream binaries or
claims hosting/trademark rights.

## Upstream Configuration

- **Source & docs:** <https://github.com/occupysaas/servidora> (Apache-2.0)
- **Container port:** `:8080` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`)
- **Database:** PostgreSQL 18 (`SERVIDORA_DATABASE_URL`)
- **ZeroAuthy OIDC SSO:**
  - Callback URL: `https://<servidora-host>/api/servidora/1/oidc/callback`
  - `SERVIDORA_URL` — Public HTTPS origin
  - `SERVIDORA_OIDC_ISSUER` — ZeroAuthy issuer URL with trailing slash
  - `SERVIDORA_OIDC_CLIENT_ID`, `SERVIDORA_OIDC_CLIENT_SECRET`, `SERVIDORA_OIDC_NAME`
- **Health endpoint:** `GET /healthz`

## Included Agent Tools (v0.1.0, stdlib-only)

1. **`servidora_list_incidents`** — Lists incidents from live Servidora Table
   API or the `0600` local sovereign drafts ledger (`~/.aither/itsm/servidora_drafts.jsonl`).
2. **`servidora_incident_draft`** — Drafts and records an ITSM incident behind
   an explicit Decision Card gate (`decision_card_approved=True`).
3. **`servidora_table_query`** — Queries records via `/api/now/table/{table}` or
   the `0600` local sovereign ledger (`~/.aither/servidora/servidora_ledger.json`).
4. **`servidora_table_upsert`** — Creates or updates table records
   (`POST /api/now/table/{table}`, `PATCH /api/now/table/{table}/{sys_id}`) behind
   a **fail-closed Decision Card gate** (`approved=True` + `decision_card_id`).
5. **`servidora_ops_query`** — Read-only queries across `/api/now/stats/{table}`,
   `/api/now/attachment`, `/api/sn_sc/servicecatalog/items`, `/api/servidora/1/sla`,
   `/api/servidora/1/flows`, `/api/servidora/1/reports`, and `/api/servidora/1/problems`.
6. **`servidora_action_dispatch`** — Fail-closed Decision-Card-gated writes for
   catalog orders (`/api/sn_sc/servicecatalog/items/{id}/order_now`), attachment
   metadata (`/api/now/attachment/file`), import sets (`/api/now/import/{table}`),
   flow triggers, problem creation, SLA acknowledgements, and report runs.
7. **`servidora_quadlet_render`** — Renders a secret-free deployment bundle
   (`aither-servidora.container`, `aither-servidora.env.example`,
   `zeroauthy-oidc.json`, `tunnel-routes.snippet.yaml`).

## Validation & Tests

```bash
adk pack validate --first-party ./awpack/packs/servidora
pytest ./awpack/packs/servidora/tests
```
