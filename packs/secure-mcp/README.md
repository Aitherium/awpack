# Core Secure MCP Server Pack (`secure-mcp`)

Fail-closed toolkit for standing up and verifying your own self-hosted MCP
server wired to your data and processes using `awnode`, `awseal`, `awwall`,
`awtunnel`, and `AitherIdentity` RFC 8628 device flow.

## Tools (4)
- `secure_mcp_plan` — Build a step-by-step self-hosted MCP deployment plan.
- `secure_mcp_allowlist_check` — Fail-closed `awwall` egress allowlist check.
- `secure_mcp_seal_verify` — Fail-closed Ed25519 `awseal verify` wrapper (preserves exit codes 0/1/2).
- `secure_mcp_client_config` — Emit `.mcp.json` using env-var token indirection only.
