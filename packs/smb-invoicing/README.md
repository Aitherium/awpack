# smb-invoicing

Local-first invoice and receipt triage for small businesses — part of the **Aither SMB Field Kit**.

Extract line items locally, detect exact duplicates, fuzzy duplicates, line-item math mismatches, and threshold overrides, gate accounting exports behind an `awdesk` Decision Card, write QuickBooks/Xero-ready CSV or JSON with **0 bytes sent to cloud**, and seal replayable `.anb` receipts.

## Install

```bash
adk pack build ./awpack/packs/smb-invoicing -o ./dist
adk pack install ./dist/smb-invoicing-0.1.0.tar.gz
adk pack enable smb-invoicing
```

## State directory

Local SQLite database, accounting exports, and `.anb` receipts live in `~/.aither/smb/smb-invoicing/` (override via `AITHER_SMB_INVOICING_DIR` or `AITHER_SMB_ROOT`).

## Tools

| Tool | Class | Purpose |
|---|---|---|
| `smb_invoice_triage` | write | Parse invoice/receipt, flag duplicates & anomalies, raise `awdesk` Decision Card |
| `smb_invoice_list` | read | List triaged invoices, optionally filtered by status or anomaly flags |
| `smb_invoice_get` | read | Inspect one invoice, line items, anomalies, and Decision Card |
| `smb_invoice_decide` | write | Apply `approve_pay`, `hold_audit`, or `reject_duplicate` with optional GL code |
| `smb_invoice_export` | write | Fail-closed local accounting CSV/JSON export (approved invoices only) |
| `smb_invoice_receipt` | read | Read and verify the SHA-256 `.anb` Agent Notebook receipt |

## Replayable notebook

- [`notebooks/invoice_triage_workflow.anb`](notebooks/invoice_triage_workflow.anb)
