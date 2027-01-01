# Fusion Coding (`fusion-coding`)

First-party AitherOS agent tool pack for multi-tier sovereign code execution and customer delivery backed by live AitherOS Fusion (`https://127.0.0.1:8150/v1/fusion/*`).

## Tools Exposed

| Tool | Backend Endpoint / Pipeline | Description |
|---|---|---|
| `fusion_coding_run` | `POST /v1/fusion/run` (`mode="code_edit"`) | Execute a multi-tier coding task with Platform Neurons pre-flight recall, MCTS checkpoints, and Ignis verification. |
| `fusion_coding_policy` | `GET`/`PUT /v1/fusion/policy`, `GET /v1/fusion/presets` | Inspect or switch the tenant/workspace preset (`sovereign`, `balanced`, `max`) and list available presets + cost benchmarks. |
| `fusion_coding_usage` | `GET /v1/fusion/usage` | Report live tier token counts, USD spend, remaining daily cap, and savings vs Copilot/Opus baselines. |
| `fusion_coding_deliver` | `openaw_business_pipeline` | Execute the unified `zeroauthy` -> `SalesCompel` -> `openaw.org` -> `Fusion` delivery pipeline. |
| `fusion_coding_awzeal_status` | `GET :8126`, `:8124`, `:8131 /health` | Probe live awzeal local inference lanes (RTX 5090 `:8126`, DGX Spark `:8124`, Spark Bonsai `:8131`) and Router (`:8150`). |
| `fusion_coding_autoscale` | `GET`/`POST /v1/fusion/autoscale` | Inspect or configure Fusion autoscale between Free Self-Hosted (`$0`) and Metered Cloud Burst modes. |
| `fusion_coding_subworld` | `POST /v1/fusion/subworld/provision` | Provision an isolated multi-tenant Sub-World with routing policy and a signed `CapabilityToken`. |

## Configuration

- `AITHER_FUSION_URL` (default: `https://127.0.0.1:8150`) — overrides the Fusion router base URL. Loopback HTTPS disables TLS verification automatically.

## Validate, Load-Test, Build & Install

```bash
python3.11 -c "from adk import pack_author; assert pack_author.validate('awpack/packs/fusion-coding').ok"
python3.11 -c "from adk import pack_author; print(pack_author.dev_load('awpack/packs/fusion-coding'))"
python3.11 -c "from adk import pack_author; print(pack_author.build('awpack/packs/fusion-coding'))"
```
