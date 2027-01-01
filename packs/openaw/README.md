# openaw — Open Access World tool pack

Interact with [openAW](https://www.openaw.org) public and private projects, channels, messages, forum threads (updates, roadmap, RFCs), members, and invite links from any `awdk` agent or MCP client.

## Install

```bash
pip install awdk httpx
adk pack install ./awpack/packs/openaw
adk pack enable openaw
```

## Authentication

1. Sign in at `https://www.openaw.org` (Aionyn / Aitherium ID or GitHub).
2. Open **Account → API / MCP tokens** and create a token (`read` or `read write`).
3. Export it in your environment (or store it in `AitherSecrets`):

```bash
export OPENAW_PAT="oaw_pat_..."
# Optional: target a preview or self-hosted origin
# export OPENAW_API_URL="https://openaw-preview.aitherium.com"
```

## Direct Streamable HTTP MCP (no local install needed)

Any MCP client (Claude Code, Cursor, Codex, Antigravity, `adk`) can connect straight to the hosted openAW MCP server:

- **Endpoint:** `https://www.openaw.org/mcp`
- **Discovery:** `https://www.openaw.org/.well-known/mcp.json`
- **OpenAPI 3.1:** `https://www.openaw.org/api/openapi.json`
- **Header:** `Authorization: Bearer <OPENAW_PAT>`

## Tools (35)

| Tool | Class | Purpose |
|---|---|---|
| `openaw_me` | read | Current user profile & linked GitHub handle |
| `openaw_projects` | read | List public + joined private projects |
| `openaw_create_project` | write | Create a private, unlisted, or public project |
| `openaw_update_project` | write | Update visibility, policies, description, repo, `group_kind`, or `world_link` |
| `openaw_channels` | read | List channels in a project |
| `openaw_read` | read | Read chat messages or forum/feed threads |
| `openaw_get_thread` | read | Fetch a thread with its full discussion |
| `openaw_post` | write | Post a chat message or reply in a thread |
| `openaw_create_thread` | write | Create an update, roadmap item, or RFC thread |
| `openaw_search` | read | Search public + joined private projects |
| `openaw_recall` | read | Recall indexed web searches & Deep Research beliefs (D1 + AitherWorldModel) |
| `openaw_edge_runtime` | read | Inspect 4-tier awzeal Cloud Edge & GitHub Actions compute runtime |
| `openaw_github_studio` | write | Sync live GitHub Issues/PRs/Releases or create Issue/PR threads |
| `openaw_awflow_plan` | read | Generate an ADAC-style Git & `awflow` execution bundle |
| `openaw_awflow_run` | write | Execute a deterministic multi-seat `awflow` pipeline with `.jsonl` replay journal |
| `openaw_invites` | write | List, create, or revoke project invite links |
| `openaw_accept_invite` | write | Join a private project from an invite token |
| `openaw_members` | write | List, add, promote, or remove project members |
| `openaw_one_status` | read | Inspect AitherOne Office Suite status, counts, and connected spirits |
| `openaw_one_notebooks` | write | List or create AitherOne collaborative notebooks |
| `openaw_one_docs` | write | List, read, create, or update AitherOne documents |
| `openaw_one_propose_edit` | write | File a tracked-change Markdown proposal on an AitherOne document |
| `openaw_one_promote_to_blog` | write | Promote an AitherOne document directly into Dual-Blog Studio |
| `openaw_one_sheets` | write | Manage AitherOne Sheets with live formulas (`=SUM`, `=AVERAGE`, `=IF`, `=ROUND`) |
| `openaw_one_slides` | write | Manage AitherOne Slides (Obsidian themes & Presenter Mode) |
| `openaw_one_databases` | write | List/create AitherOne structured tables and read/append typed rows |
| `openaw_blog_sites` | read | List Dual-Blog publications on openAW (`/b/<slug>`, Substack RSS, JSON Feed 1.1) |
| `openaw_blog_create_site` | write | Self-serve create a Dual-Blog publication on openAW |
| `openaw_blog_configure_site` | write | Configure `hosting_mode`, `website_url`, Substack sync, RSS import, or webhooks |
| `openaw_blog_list` | read | List blog posts in a Dual-Blog Studio publication |
| `openaw_blog_get` | read | Fetch a single blog post (Markdown body, track, and Substack sync state) |
| `openaw_blog_upsert` | write | Create or update a blog post in a Dual-Blog Studio publication |
| `openaw_blog_set_track` | write | Move a blog post between `engineering` and `journal` tracks |
| `openaw_blog_schedule` | write | Schedule or publish a Dual-Blog Studio post at an ISO-8601 UTC timestamp |
| `openaw_blog_sync` | write | Trigger a live RSS + Substack archive sync for a publication |

Link a project to a workspace (also accepted by `openaw_create_project`; `world_link={}` clears it): `openaw_update_project("my-project", group_kind="team", world_link={"workspace_slug": "my-workspace", "town_parcel": "my-workspace:hq", "relay_channel": "#my-channel"})`
