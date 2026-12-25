# Aither Sovereign Mail & Calendar Pack (`aither-mail-calendar`)

Sovereign email and calendar agent tools with a **fail-closed Decision Card
gate** on every outbound email send and `0600` local draft/receipt storage.

## Tools (4)
- `mail_calendar_status` — Probe local Proton Bridge / AitherMail ports and OAuth connectors.
- `mail_draft_reply` — Persist an outbound draft (`0600`) and emit a Decision Card confirmation request.
- `mail_send_confirmed` — Fail-closed send gate requiring verified Decision Card approval.
- `calendar_propose_slots` — Deterministic conflict-free next-business-day meeting slot proposer.
