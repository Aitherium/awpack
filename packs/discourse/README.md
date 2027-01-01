# discourse (awpack)

Self-hosted long-form community forum integration for AitherOS, built around
upstream [Discourse](https://github.com/discourse/discourse) (`GPL-2.0-or-later`)
and the Apache-2.0 [`awdiscourse`](../../AitherOS/packages/awdiscourse) brick.

**Clean GPL boundary:** This pack does not vendor, fork, or link Discourse's
Ruby/Ember source code. Discourse runs strictly as its own isolated OCI container
(`docker.io/discourse/discourse`) behind Podman Quadlets, talking to AitherOS
exclusively over OpenID Connect, SMTP, REST/MCP, and HMAC-SHA256 webhooks.

## What this pack provides

- **18 agent-callable tools** (`discourse_about`, `discourse_categories`,
  `discourse_latest`, `discourse_topic`, `discourse_search`,
  `discourse_draft_reply`, `discourse_post_reply`, `discourse_create_topic`,
  `discourse_oidc_config`, `discourse_quadlet_render`,
  `discourse_signx_oidc_config`, `discourse_signx_draft_note`,
  `discourse_safeguards_verify_egress`, `discourse_safeguards_verify_seal`,
  `discourse_safeguards_annual_report`, `discourse_chat_channels`,
  `discourse_chat_messages`, `discourse_send_chat_message`) with env-pinned
  target URL and fail-closed write gates.
- **Sovereign Podman Quadlet rendering** (`awdiscourse quadlet-render`) pairing
  official `docker.io/discourse/discourse` (serving HTTP on container port `80`)
  with PostgreSQL (`pgvector:pg17`) and BSD-3 Valkey (`valkey:8-alpine`), compatible
  with immutable `awnix` hosts.
- **Zero-custom-code SSO** using Discourse's bundled core OpenID Connect wired to
  `AitherIdentity` (`https://idp.aitherium.com/identity`) or a tenant `zeroauthy`
  IdP via `POST /internal/oidc/clients/ensure`.
- **`awcrowd` synthesis**: read Discourse threads straight into `awcrowd query`
  via `--source discourse:https://forums.aitherium.com`.

## Public Cutover (`forums.aitherium.com`)

1. Start the Quadlet stack on `127.0.0.1:8377` and verify `GET /about.json` returns `HTTP 200`.
2. Register the OIDC client `awdiscourse-forums` with callback
   `https://forums.aitherium.com/auth/oidc/callback` in `AitherIdentity`, and
   apply the site settings from `awdiscourse oidc-config`.
3. Update `forums.aitherium.com` in `AitherOS/config/tunnel-routes.yaml` to point
   at `http://aither-discourse:80`, regenerate via
   `python3.11 AitherOS/services/mesh/tunnel_route_sync.py --emit cloudflared --write`,
   and detach the legacy `cloudflare/forums-redirect` edge worker route once verified.
