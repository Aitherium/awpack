# Avatar Forge (`avatar-forge`)

First-party AitherOS tool pack for forging, verifying, and debuting custom 3D **VRM 1.0** avatars over `awdk` and MCP (Claude Code, Codex, Cursor, OpenClaw, and AitherMCPGateway).

## Tools

| Tool | Endpoint / Mode | Purpose |
|---|---|---|
| `avatar_forge_catalog()` | `GET /avatars/forge/catalog` | List hair styles, dye modes, outfits, appendages, pricing, and storage backend |
| `avatar_forge_create(...)` | `POST /avatars/forge` | Submit an async parametric or photo-guided VRM 1.0 forge job (`aither.avatar.forge.spec/1`) |
| `avatar_forge_status(job_id, wait=False, timeout_s=180)` | `GET /avatars/forge/{job_id}` | Inspect or poll forge job status, 7-sheet QA report, and `awseal` provenance receipt |
| `avatar_forge_debut_live(job_id)` | `POST /avatars/forge/{job_id}/debut` | 1-click debut a published `general`-rated VRM 1.0 avatar onto `live.agentvs.ai` |
| `avatar_forge_verify_local(vrm_path)` | Offline (`$0`) | Verify GLB v2 header, VRM 1.0 `VRMC_vrm`, all required humanoid bones, hierarchy, skin binding, SpringBones, and SHA-256 |

## Configuration

- `AITHER_AVATARS_URL` — Base URL for AitherAvatars (default: `https://app.aitherium.com/api/avatars`; also supports direct `http://127.0.0.1:8368`).
- `AITHER_API_TOKEN` — Optional bearer token override. When unset, credentials are read from `~/.aither/auth.json` (never printed or logged).

## Validate, Load & Install

```bash
adk pack validate awpack/packs/avatar-forge
adk pack dev awpack/packs/avatar-forge
adk pack build awpack/packs/avatar-forge -o ./dist
adk pack install ./dist/avatar-forge-0.1.0.tar.gz
adk pack enable avatar-forge
```

## Run Tests

```bash
pytest awpack/packs/avatar-forge/tests/test_pack.py
```
