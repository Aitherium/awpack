# GameDev DarkMatter Operating Mode Pack (`mode-gamedev-darkmatter`)

First-party Apache-2.0 `aither.pack/v2` tool pack composing:

- **Saga (`:8793`)** -- branching narrative world graphs, factions, quests, lore, and D20 fate checks.
- **DarkMatter Engine (`/var/mnt/d/dark-matters`)** -- Three.js/WebGL 3D worlds, VRM avatars, and Kimodo 51-bone `.vrma` mocap (zero procedural stick figures).
- **Prometheus World Engine (`:8178` / `awpredict`)** -- deterministic counterfactual physics and world simulation rollouts.
- **awdk Digital Twins** -- portable zero-secret starter kits wiring `saga`, `prometheus`, `demi`, and `iris` to `https://mcp.aitherium.com/mcp` for Sovereign local models (`$0`) or OpenRouter/BYOK providers.

## Tools (4)

Zero external dependencies (Python 3.11+ stdlib only):

- `gamedev_pack_status` -- Audits local readiness of Saga (`:8793`), DarkMatter Engine (`DARKMATTER_DIR`), Prometheus (`:8178`), `awdk`/`adk` CLI availability, and BYOK API key presence booleans (never key values).
- `gamedev_scaffold_project` -- Scaffolds `darkmatter.scene.json`, `saga.worldgraph.json`, `prometheus.sim.yaml`, and `awdk.twins.yaml` inside `target_dir` with fail-closed slug validation and path-traversal/symlink guards.
- `gamedev_world_rollout_plan` -- Builds a deterministic Saga narrative + DarkMatter scene graph + Prometheus counterfactual rollout plan JSON, with safe loopback-only Prometheus health probing and clean offline fallback.
- `gamedev_export_twin_kit` -- Emits a portable zero-secret `.mcp.json` + `awdk.twins.yaml` + launch script bundle wiring local Digital Twins to `https://mcp.aitherium.com/mcp` and `mode-gamedev-darkmatter`.

## Security Invariants

- Fail-closed slug and canonical path-containment guard rejecting `..`, separators, symlinks, and filesystem root targets.
- Loopback-only, no-redirect SSRF guard on all local service probes.
- Zero secret leakage: API keys are reported strictly as presence booleans and exported bundles emit `${ENV_VAR}` placeholders only.

## Quickstart

```bash
adk pack validate --first-party ./awpack/packs/mode-gamedev-darkmatter
ruff check ./awpack/packs/mode-gamedev-darkmatter
pytest ./awpack/packs/mode-gamedev-darkmatter/tests
adk pack build ./awpack/packs/mode-gamedev-darkmatter -o ./dist
adk pack install ./dist/mode-gamedev-darkmatter-0.1.0.tar.gz
adk pack enable mode-gamedev-darkmatter
```

License: Apache-2.0.
