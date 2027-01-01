# salescompel

An open-source Salesforce replacement (`v0.1.1`) that speaks the Salesforce
APIs (v65.0 — OAuth, REST, SOQL, Bulk API 2.0, SOAP, and Metadata API) so
standard clients such as the Salesforce CLI, JSforce, and `simple-salesforce`
work directly against your self-hosted PostgreSQL 17 instance. Licensed
Apache-2.0.

**This pack is not SalesCompel.** It is built by the
[OccupySaaS](https://occupysaas.com) community at
[github.com/occupysaas/salescompel](https://github.com/occupysaas/salescompel).
The pack records how to run the pinned upstream release image and ships three
Decision-Card-gated CRM tools for `awdk` agents.

## Upstream Release (`v0.1.1`) & Migration Guide

- **Pinned container image (`0.1.1`):**
  `ghcr.io/occupysaas/salescompel:sha256-0f689e63c90b2d188e0982a614316f52008c03a67e40cb3256522c2bc8796503`
- **Migrating from Salesforce (dry run, load & cutover):**
  [Migrating from Salesforce](https://github.com/occupysaas/salescompel/blob/main/docs/migrating-from-salesforce.md)
- **Compatibility matrix:**
  [Compatibility](https://github.com/occupysaas/salescompel/blob/main/docs/compatibility.md)
  (read before migrating an org — Apex and Lightning components are not yet supported)
- **ZeroAuthy OIDC sign-in:**
  [Sign-in providers](https://github.com/occupysaas/salescompel/blob/main/docs/sign-in-providers.md)
  (callback `/services/authcallback/zeroauthy`, runtime secret `SALESCOMPEL_AUTH_SECRET_ZEROAUTHY`)

## Three-Principal PostgreSQL 17 Architecture

SalesCompel enforces **three strictly separated database principals** so the
HTTP server process can never reshape the schema (`serve` refuses to start if
given owner privileges):

| Variable | Role / Group | Used by |
| --- | --- | --- |
| `MIGRATION_DATABASE_URL` | `salescompel_operator` (`salescompel_owner`) | `migrate up`, `user create`, `metadata worker` |
| `DATABASE_URL` | `salescompel_records_login` (`salescompel_records`) | `serve` — CRM record queries |
| `AUTH_DATABASE_URL` | `salescompel_identity_login` (`salescompel_identity`) | `serve` — identity & auth queries |

Append `options=-c%20role%3Dsalescompel_owner` to `MIGRATION_DATABASE_URL` when
running `migrate up` so created schemas belong to `salescompel_owner`.

## Operational Notes

- **Migrations are forward-only and never run at startup.** Always run
  `salescompel migrate up` before starting `salescompel serve`.
- **Metadata worker:** run `salescompel metadata worker` alongside `serve` with
  `MIGRATION_DATABASE_URL` so Metadata API deploys and Setup saves apply.
- **TLS required on non-loopback listeners.** `serve` binds plain HTTP only on
  loopback (`127.0.0.1`); pass `--tls-cert` and `--tls-key` for `:8443`, or
  front a loopback listener with Caddy (see `cloudflare/openaw-app/docker-compose.enterprise.yml`).
- **Reverse proxy rate limits:** pass `--trusted-proxy <cidr>` behind Caddy/nginx
  so auth throttles key on `X-Forwarded-For` rather than the proxy's IP.

## Agent Tools (v0.2.0)

In addition to recording how to deploy upstream SalesCompel `0.1.1`, this pack
ships three Decision-Card-gated CRM tools backed by a `0600` local sovereign
ledger (and live SalesCompel REST sync):

- `crm_pipeline_summary` — Stage breakdown and total USD value across open deals.
- `crm_lead_upsert` — Create or update a lead behind a fail-closed Decision Card gate.
- `crm_deal_advance` — Advance a deal stage (`lead -> qualified -> proposal -> negotiation -> closed_won|closed_lost`) with Decision Card approval and history logging.

## What this pack does not do

It does not vendor upstream SalesCompel Go source, host their service, or grant
any trademark right.
