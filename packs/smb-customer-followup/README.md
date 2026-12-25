# smb-customer-followup

Scheduled local `awrise` sweep for stale quotes and customers — part of the **Aither SMB Field Kit**.

Detect quotes and customer accounts that have gone quiet, draft tailored follow-ups, require one `awdesk` Decision Card batch sign-off (with optional exclusions or high-priority-only filtering), stage approved messages to a local outbox, and seal replayable `.anb` receipts with **0 bytes sent to cloud**.

## Install

```bash
adk pack build ./awpack/packs/smb-customer-followup -o ./dist
adk pack install ./dist/smb-customer-followup-0.1.0.tar.gz
adk pack enable smb-customer-followup
```

## State directory

Local SQLite database, staged batch outbox files, and `.anb` receipts live in `~/.aither/smb/smb-customer-followup/` (override via `AITHER_SMB_FOLLOWUP_DIR` or `AITHER_SMB_ROOT`).

## Tools

| Tool | Class | Purpose |
|---|---|---|
| `smb_followup_upsert_record` | write | Add or update a local quote/customer account record |
| `smb_followup_sweep` | write | Sweep open records stale `>= stale_days`, draft reminders, raise batch Decision Card |
| `smb_followup_list` | read | List follow-up batches or queued customer items inside one batch |
| `smb_followup_decide_batch` | write | Apply batch sign-off (`approve_all`/`approve_high_priority`/`hold_review`/`cancel_batch`) |
| `smb_followup_schedule_spec` | read | Emit an `awrise` recurring schedule spec (zero cloud cron) |
| `smb_followup_receipt` | read | Read and verify the SHA-256 `.anb` Agent Notebook receipt |

## Replayable notebook

- [`notebooks/customer_followup_workflow.anb`](notebooks/customer_followup_workflow.anb)
