# smb-order-intake

Local-first order and quote intake for small businesses — part of the **Aither SMB Field Kit**.

Parse inbound email, PDF, or web-form orders into structured JSON, gate every release behind an `awdesk` Decision Card ("nothing exports without your click"), write ERP-ready CSV/JSON locally, and seal a replayable `.anb` Agent Notebook receipt with **0 bytes sent to external clouds**.

## Install

```bash
adk pack build ./awpack/packs/smb-order-intake -o ./dist
adk pack install ./dist/smb-order-intake-0.1.0.tar.gz
adk pack enable smb-order-intake
```

## State directory

Local SQLite database, exports, and `.anb` receipts live in `~/.aither/smb/smb-order-intake/` (override via `AITHER_SMB_ORDER_INTAKE_DIR` or `AITHER_SMB_ROOT`).

## Tools

| Tool | Class | Purpose |
|---|---|---|
| `smb_order_extract` | write | Parse email/PDF/form text into structured order JSON + raise `awdesk` Decision Card |
| `smb_order_list` | read | List local orders filtered by status |
| `smb_order_get` | read | Inspect one order, its line items, and linked Decision Card |
| `smb_order_decide` | write | Apply `approve`, `hold`, or `reject` on the Decision Card and seal `.anb` receipt |
| `smb_order_export` | write | Fail-closed local CSV or ERP JSON export (approved orders only) |
| `smb_order_receipt` | read | Read and verify the SHA-256 `.anb` Agent Notebook receipt |

## Replayable notebook

- [`notebooks/order_intake_workflow.anb`](notebooks/order_intake_workflow.anb)
