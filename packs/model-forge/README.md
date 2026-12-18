# Aither Model Forge (`model-forge`)

First-party AitherOS `awpack` tool pack for discovering, license-gating, X-Raying, building (PTQ1_0 / MixedV3-Hadamard / Whisper-Small audio graft / LoRA), and deploying open-weight models via `AitherModelForge` (`:8242`).

## Tools Exposed

| Tool | Endpoint | Description |
|---|---|---|
| `forge_discover` | `POST /api/forge/discover` | Search Hugging Face open-weight models with fail-closed license gating, VRAM footprint, hardware fit, and cost/credit quotes. |
| `forge_xray` | `POST /api/forge/xray` | Zero-download `config.json` + GGUF HTTP-Range header X-Ray, `H_128` alignment check, license verdict, and hardware fit. |
| `forge_build` | `POST /api/forge/build` | Launch PTQ1_0 / MixedV3-Hadamard / audio-graft / LoRA builds with `awdesk` Decision Card approval gate for paid `aws_burst` runs. |
| `forge_job_status` | `GET /api/forge/jobs[/{job_id}]` | Inspect a single forge job or list all tracked build jobs. |
| `forge_deploy` | `POST /api/forge/deploy` | Verify GGUF + SHA-256, launch managed `awzeal-d`, run smoke probe, and register `forge/<slug>` with `AitherMicroScheduler` (`:8150`). |
| `forge_undeploy` | `DELETE /api/forge/deployments/{slug}` | Stop a managed `awzeal-d` subprocess and unregister it from `AitherMicroScheduler`. |
| `forge_list_deployments` | `GET /api/forge/deployments` | List active and persisted Model Forge deployments. |

## Configuration

- `AITHER_MODELFORGE_URL` (default: `http://127.0.0.1:8242`) — base URL for `AitherModelForge`.

When `:8242` is unreachable, every tool returns structured JSON:

```json
{"ok": false, "error": "...", "hint": "Start aither-modelforge.service on :8242"}
```

## Validate, Load-Test, Build & Install

```bash
adk pack validate awpack/packs/model-forge
adk pack dev awpack/packs/model-forge
adk pack build awpack/packs/model-forge
adk pack install awpack/packs/model-forge/dist/model-forge-1.0.0.tar.gz
adk pack enable model-forge
```
