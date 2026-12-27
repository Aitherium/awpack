# smb-lead-response

Local-first inbound lead qualification, reply drafting, and CRM logging — part of the **Aither SMB Field Kit**.

Score inbound leads locally, draft tailored responses with next-business-day calendar slots, require explicit `awdesk` Decision Card approval before staging any reply, log to a local SalesCompel-compatible JSONL CRM ledger, and seal replayable `.anb` receipts with **0 bytes sent to external clouds**.

## Install

```bash
adk pack build ./awpack/packs/smb-lead-response -o ./dist
adk pack install ./dist/smb-lead-response-0.1.0.tar.gz
adk pack enable smb-lead-response
```

## State directory

Local SQLite database, staged outbox files, local CRM JSONL, and `.anb` receipts live in `~/.aither/smb/smb-lead-response/` (override via `AITHER_SMB_LEAD_RESPONSE_DIR` or `AITHER_SMB_ROOT`).

## Tools

| Tool | Class | Purpose |
|---|---|---|
| `smb_lead_qualify` | write | Score inquiry, propose 3 calendar slots, draft reply, raise `awdesk` Decision Card |
| `smb_lead_list` | read | List local leads filtered by tier (`hot`/`warm`/`nurture`) or status |
| `smb_lead_get` | read | Inspect one lead, draft reply, slots, and Decision Card |
| `smb_lead_decide` | write | Apply `approve_send`, `edit_hold`, or `disqualify`; stage local outbox on approval |
| `smb_lead_log_crm` | write | Append SalesCompel-compatible JSONL record locally |
| `smb_lead_receipt` | read | Read and verify the SHA-256 `.anb` Agent Notebook receipt |

## Replayable notebook

- [`notebooks/lead_response_workflow.anb`](notebooks/lead_response_workflow.anb)
