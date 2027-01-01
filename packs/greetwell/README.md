# greetwell

Sovereign customer support integration pack for **Greetwell** (the Apache-2.0
clean-room Intercom-compatible support inbox, website chat widget, tickets, and
help center from the [OccupySaaS](https://occupysaas.com) community at
[github.com/occupysaas/greetwell](https://github.com/occupysaas/greetwell)),
wired to **ZeroAuthy OIDC**, **Servidora ITSM**, **Gidora Issues**, and
**Sophidora Wiki**.

**This pack is not Greetwell.** It documents how to run the upstream image/source
and provides seven stdlib-only agent tools. It never vendors upstream binaries or
claims Intercom affiliation or trademark rights.

## Upstream Configuration

- **Source & docs:** <https://github.com/occupysaas/greetwell> (Apache-2.0)
- **Container port:** `:8080` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`)
- **Database:** PostgreSQL 18 (`GREETWELL_DATABASE_URL`)
- **ZeroAuthy OIDC SSO:** `GREETWELL_URL`, `GREETWELL_OIDC_ISSUER`,
  `GREETWELL_OIDC_CLIENT_ID`, `GREETWELL_OIDC_CLIENT_SECRET`, `GREETWELL_OIDC_NAME`
- **Health endpoint:** `GET /healthz`

## Included Agent Tools (v0.1.0, stdlib-only)

1. **`greetwell_list_conversations`** — List/filter conversations via `GET /conversations`
   or the `0600` local sovereign ledger (`~/.aither/greetwell/greetwell_inbox.json`).
2. **`greetwell_get_conversation`** — Fetch full thread detail (`GET /conversations/{id}`).
3. **`greetwell_reply_conversation`** — Decision-Card-gated customer reply or internal note
   (`POST /conversations/{id}/reply`).
4. **`greetwell_escalate_ticket`** — Decision-Card-gated ticket creation and cross-suite
   escalation to **Servidora** (`/api/now/table/{table}`) or **Gidora** (`/rest/api/3/issue`).
5. **`greetwell_help_center_search`** — Search Help Center articles (`GET /articles`) with
   Sophidora KB sync linkage (`/wiki/api/v2/pages`).
6. **`greetwell_widget_config`** — Read or Decision-Card-gated update of website chat widget
   origins and identity verification settings (`/api/greetwell/1/widget`).
7. **`greetwell_manage_tags_segments`** — List tags/segments or create/attach conversation tags
   behind a Decision Card gate (`/tags`, `/segments`, `/conversations/{id}/tags`).

## Validation & Tests

```bash
adk pack validate --first-party ./awpack/packs/greetwell
pytest ./awpack/packs/greetwell/tests
```
