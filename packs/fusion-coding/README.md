# Fusion Coding (`fusion-coding`)

First-party AitherOS agent tool pack for multi-tier sovereign code execution and customer delivery backed by live AitherOS Fusion (`https://127.0.0.1:8150/v1/fusion/*`).

## Tools Exposed

| Tool | Backend Endpoint / Pipeline | Description |
|---|---|---|
| `fusion_coding_run` | `POST /v1/fusion/run` (`mode="code_edit"`) | Execute a multi-tier coding task with Platform Neurons pre-flight recall, MCTS checkpoints, and Ignis verification. |
| `fusion_coding_policy` | `GET`/`PUT /v1/fusion/policy`, `GET /v1/fusion/presets` | Inspect or switch the tenant/workspace preset (`sovereign`, `balanced`, `max`) and list available presets + cost benchmarks. |
| `fusion_coding_usage` | `GET /v1/fusion/usage` | Report live tier token counts, USD spend, remaining daily cap, and savings vs Copilot/Opus baselines. |
| `fusion_coding_deliver` | `openaw_business_pipeline` | Execute the unified `zeroauthy` -> `SalesCompel` -> `openaw.org` -> `Fusion` delivery pipeline. |

## Configuration

- `AITHER_FUSION_URL` (default: `https://127.0.0.1:8150`) — overrides the Fusion router base URL. Loopback HTTPS disables TLS verification automatically.

## Validate, Load-Test, Build & Install

```bash
python3.11 -c "from adk import pack_author; assert pack_author.validate('awpack/packs/fusion-coding').ok"
python3.11 -c "from adk import pack_author; print(pack_author.dev_load('awpack/packs/fusion-coding'))"
python3.11 -c "from adk import pack_author; print(pack_author.build('awpack/packs/fusion-coding'))"
```
