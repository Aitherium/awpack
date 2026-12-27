# smb-ops-desk

Daily local morning brief, exception summary, and unified `awdesk` Decision Card inbox digest for SMB owners — part of the **Aither SMB Field Kit**.

Reads sibling SMB Field Kit SQLite databases locally (read-only) to produce a zero-terminal morning brief, ranks every open `awdesk` Decision Card by urgency and age, tracks operational exceptions, and seals replayable `.anb` receipts with **0 bytes sent to cloud**.

## Install

```bash
adk pack build ./awpack/packs/smb-ops-desk -o ./dist
adk pack install ./dist/smb-ops-desk-0.1.0.tar.gz
adk pack enable smb-ops-desk
```

## State directory

Local SQLite database, Markdown briefs, and `.anb` receipts live in `~/.aither/smb/smb-ops-desk/` (override via `AITHER_SMB_OPS_DESK_DIR` or `AITHER_SMB_ROOT`).

## Tools

| Tool | Class | Purpose |
|---|---|---|
| `smb_ops_record_exception` | write | Log an operational exception for the next morning brief |
| `smb_ops_inbox_digest` | read | Compile urgency-ranked open `awdesk` Decision Cards across all SMB packs |
| `smb_ops_morning_brief` | write | Generate daily Markdown/JSON brief + Decision Card + `.anb` receipt |
| `smb_ops_decide_brief` | write | Apply `acknowledge_brief`, `escalate_exceptions`, or `defer_review` |
| `smb_ops_list_briefs` | read | List generated morning briefs |
| `smb_ops_receipt` | read | Read and verify the SHA-256 `.anb` Agent Notebook receipt |

## Replayable notebook

- [`notebooks/ops_desk_workflow.anb`](notebooks/ops_desk_workflow.anb)
