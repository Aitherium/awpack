# zeroauthy

An identity provider for your own machine: sign-in, OIDC, MFA, social and
enterprise connections — a clean-room, Apache-2.0 alternative to a hosted auth
vendor.

**This pack is not zeroauthy.** zeroauthy is built and released by the
[OccupySaaS](https://occupysaas.com) community at
[github.com/occupysaas/zeroauthy](https://github.com/occupysaas/zeroauthy).
The pack gives the product a shelf entry with commands checked against their
README, plus three stdlib-only OIDC helper tools for openAW Spaces.

## What you get

`awpack install zeroauthy` copies this directory to `~/.aither/agents/zeroauthy/`.
It does not vendor or run upstream code. Follow the `install:` runbook in
`pack.yaml` to run the upstream container or release binary:

- Source and docs: their repo, Apache-2.0.
- Image: `ghcr.io/occupysaas/zeroauthy:1.0.0-rc.1` (public).
- Also published: release binaries for linux/amd64, linux/arm64 and
  darwin/arm64, with a `SHA256SUMS` file.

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

The server will not start without a TLS certificate pair and a master key.
Their `docs/quickstart.md` covers both. The run command in `pack.yaml` assumes
`certs/cert.pem`, `certs/key.pem` and `master.key` relative to your working
directory.

## Status

`preview`. The upstream release is `v1.0.0-rc.1`, a prerelease. Their
[compatibility matrix](https://github.com/occupysaas/zeroauthy/blob/main/docs/compat/matrix.md)
lists what is and is not covered.

## What this pack does not do

- It does not vendor their code, host their service, or grant any trademark
  right. `AitherOS/config/orgs/occupysaas.yaml` records that boundary under
  `not_offered`.
- Its tools never store, accept, or echo OIDC client secrets or master keys.
