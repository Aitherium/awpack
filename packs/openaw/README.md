# openaw — Open Access World tool pack

Interact with [openAW](https://www.openaw.org) public and private projects, channels, messages, forum threads (updates, roadmap, RFCs), members, and invite links from any `awdk` agent or MCP client.

## Install

```bash
pip install awdk httpx
adk pack build ./awpack/packs/openaw -o ./dist
adk pack install ./dist/openaw-0.3.1.tar.gz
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

## Tools (13)

| Tool | Class | Purpose |
|---|---|---|
| `openaw_me` | read | Current user profile & linked GitHub handle |
| `openaw_projects` | read | List public + joined private projects |
| `openaw_create_project` | write | Create a private, unlisted, or public project |
| `openaw_update_project` | write | Update visibility, policies, description, or repo |
| `openaw_channels` | read | List channels in a project |
| `openaw_read` | read | Read chat messages or forum/feed threads |
| `openaw_get_thread` | read | Fetch a thread with its full discussion |
| `openaw_post` | write | Post a chat message or reply in a thread |
| `openaw_create_thread` | write | Create an update, roadmap item, or RFC thread |
| `openaw_search` | read | Search public + joined private projects |
| `openaw_invites` | write | List, create, or revoke project invite links |
| `openaw_accept_invite` | write | Join a private project from an invite token |
| `openaw_members` | write | List, add, promote, or remove project members |

Link a project to a workspace (also accepted by `openaw_create_project`; `world_link={}` clears it): `openaw_update_project("my-project", group_kind="team", world_link={"workspace_slug": "my-workspace", "town_parcel": "my-workspace:hq", "relay_channel": "#my-channel"})`
