# gtm-infra (`awpack`)

First-party Headless GTM Infrastructure tool pack for `awdk`, `awsh`, Claude Code,
Codex, Cursor, and AitherOS agents.

- **Hosted Edge Plane:** `https://www.openaw.org/api/projects/<slug>/gtm/*` (Cloudflare D1)
- **Auth:** Automatically reads `~/.aither/auth.json` (`adk login`) or `OPENAW_TOKEN` — zero pasted secrets.
- **Safety Gate:** Creating any workflow with `emit_webhook` enforces HTTPS + SSRF checks and requires explicit `decision_card_approved=True` before registering external webhook egress.
