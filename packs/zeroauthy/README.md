# zeroauthy

An open-source, self-hostable identity server that speaks Auth0's
Authentication and Management APIs — **OpenID Certified** for the Basic,
Config, and Form Post OP profiles, licensed Apache-2.0.

**This pack is not zeroauthy.** zeroauthy is built and released by the
[OccupySaaS](https://occupysaas.com) community at
[github.com/occupysaas/zeroauthy](https://github.com/occupysaas/zeroauthy).
The pack gives the product a shelf entry with commands checked against their
`v1.0.0` release, plus three stdlib-only OIDC helper tools for openAW Spaces.

## Upstream Release (`v1.0.0`)

- **Source & docs:** <https://github.com/occupysaas/zeroauthy> (Apache-2.0)
- **Pinned ZeroAuthy 1.0 image digest:**
  `ghcr.io/occupysaas/zeroauthy:sha256-36d37bfd24b8e4df446f4bc8cd56c1a71aad695bd6b83f74b16239eb29766dfd`
- **Also published:** static release binaries for `linux/amd64`, `linux/arm64`,
  and `darwin/arm64` with `SHA256SUMS`.
- **Health endpoints:** `GET /healthz` (liveness) and `GET /readyz` (storage readiness).
- **Reverse-proxy deployment:** run with `ZEROAUTHY_SERVER__LISTEN=:8080`,
  `ZEROAUTHY_SERVER__BASE_DOMAIN`, `ZEROAUTHY_SERVER__TRUST_PROXY_HEADERS=true`,
  and `ZEROAUTHY_SERVER__TRUSTED_PROXY_CIDRS` behind Caddy or another TLS proxy
  (see [deployment guide](https://github.com/occupysaas/zeroauthy/blob/main/docs/deployment.md#behind-a-reverse-proxy)).
- **Migrating from Auth0:** see upstream
  [Migrating from Auth0](https://github.com/occupysaas/zeroauthy/blob/main/docs/migrating-from-auth0.md)
  and [compatibility page](https://github.com/occupysaas/zeroauthy/blob/main/docs/compatibility.md).

## Included Agent Tools (stdlib-only)

1. `zeroauthy_oidc_discovery(issuer="https://zeroauthy.aitherium.com", timeout_s=5.0)` —
   Fetches and validates `/.well-known/openid-configuration` over `https://`,
   checking endpoint URLs and PKCE `S256` support.
2. `zeroauthy_health_check(base_url="https://zeroauthy.aitherium.com", local_url="", timeout_s=3.0)` —
   Probes OIDC discovery, `/admin/`, and optional local `:8443` container health.
3. `zeroauthy_space_binding_template(project_slug, issuer=..., client_id="", role_claim="groups", role_map=None, auto_provision=True, enabled=True)` —
   Generates a validated `PUT /api/projects/<slug>/integrations/zeroauthy`
   payload for openAW Group/Role-to-Space RBAC synchronization (zero secrets).

## Before you run it

zeroauthy requires a 32-byte base64 master key (`ZEROAUTHY_SECURITY__MASTER_KEY`
or `master.key`) and HTTPS (either `ZEROAUTHY_SERVER__TLS_SELF_SIGNED=true` for
local evaluation, your own TLS cert pair, ACME, or a TLS reverse proxy such as
`Caddyfile.enterprise`).

## What this pack does not do

- It does not vendor their code, host their service, or grant any trademark
  right. `AitherOS/config/orgs/occupysaas.yaml` records that boundary under
  `not_offered`.
- Its tools never store, accept, or echo OIDC client secrets or master keys.
