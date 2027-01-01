# Aither Business Desk (`business-desk`)

The non-technical business flavor meta-pack for **AitherOS**, unifying:

- **AitherOne Office Suite** (`openaw.org/one` & `app.aitherium.com/workspace/one`) — Docs & Notes, Sheets, Slides, Tables, Proposals, and Company Brain
- **`awdk` Business Agent Fleet** — all 5 local-first SMB Field Kit packs (`smb-ops-desk`, `smb-lead-response`, `smb-order-intake`, `smb-invoicing`, `smb-customer-followup`), `openaw`, `deep-research`, `awdecide`, and `opencopilot shield`
- **Aither Local Model Family (`$0` Self-Hosted First)** — automatic hardware-adaptive selection across `AitherCore-3B`, `AitherBits-4B-v3`, `AitherCore-8B`, `AitherCore-14B-Spine-v2.1` + `aithercore/business-ops` LoRA, `AitherZeal-35B` (`aitherzeal-35b` / `aitherzeal-35b-v3` / `aitherzeal-35b-engineer-mixed`), and `Bonsai-2.5-27B` (`bonsai2.5-27b`)
- **Aitherium `.WORKFORCE` Managed Agent Twins on Platform of Choice** — Desktop PC/Mac/Linux, Office Box (`awnix`), Own Cloud/VPS (Docker/Podman on Hetzner, AWS, GCP, Azure, DO), or Aitherium Managed Sovereign Twin (`aith.cloud`)
- **5-Minute Claude / Anthropic Migration** — 100% local import of `claude.ai` export ZIPs, `claude_desktop_config.json`, and `CLAUDE.md` with automatic secret/PII redaction and `0 bytes` uploaded to any cloud.

## Tools

| Tool | Purpose |
| --- | --- |
| `business_desk_status` | Active privacy posture, hardware-matched AitherCore model, `.WORKFORCE` twin roster, workspace URLs, and savings vs. Claude |
| `business_desk_configure` | Configure business name, privacy mode (`sovereign`/`balanced`/`managed`), hosting platform, and enabled `.WORKFORCE` departments |
| `business_desk_select_model` | Pick the optimal local AitherCore / AitherBits / AitherZeal / Bonsai-2.5-27B model for a host's RAM and VRAM |
| `business_desk_plan_twin` | Generate a `.WORKFORCE` Managed Agent Twin plan + Compose/Quadlet spec for the chosen platform |
| `business_desk_migrate_claude` | Import Claude exports, projects, instructions, and MCP configs locally into Company Brain + AitherOne |
| `business_desk_workspaces` | Return canonical `openaw.org/one`, `openaw.org/business`, `app.aitherium.com`, `.WORKFORCE`, and `aither://business` links |
