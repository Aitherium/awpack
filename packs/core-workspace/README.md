# Core-8 Workspace (`core-workspace`)

One plain-and-simple first-party `awdk` tool pack and standalone CLI over all **8 AitherOS Core Pillars** plus the **Virtual Phone Twin**.

## Pillars & Default Local Endpoints

| # | Pillar | Local Service | Default Endpoint / Store | Tools |
|---|--------|---------------|--------------------------|-------|
| 1 | OS / Desk | `awdesk` + `adk` harness | `http://127.0.0.1:47931`, `:8362` | `core_status` |
| 2 | Browser | `Obscura` / `AitherBrowser` | `http://127.0.0.1:3000/mcp`, `:8132` | `core_browser_status` |
| 3 | Docs | `AitherOne` | `http://127.0.0.1:8224` (`AITHERONE_URL`) | `core_docs_list`, `core_docs_read`, `core_docs_save` |
| 4 | Files & Sync | `AitherStrata` + `~/AitherDrive/` | `http://127.0.0.1:9445` (`AITHER_STRATA_URL`) | `core_files_list`, `core_files_sync_status`, `core_files_sync_now`, `core_files_delete` |
| 5 | Calendar & Time | `awnix_calendar_store` | `~/.local/state/awnix/calendar.sqlite` or `calendar.json` (`AITHER_CALENDAR_PATH`) | `core_calendar_list`, `core_calendar_add_event` |
| 6 | Mail | `AitherMail` | `http://127.0.0.1:8205` (`AITHERMAIL_URL`) | `core_mail_status`, `core_mail_inbox`, `core_mail_search`, `core_mail_draft`, `core_mail_send` |
| 7 | Messenger / Room | `AitherRoom` / Relay | `http://127.0.0.1:8350` (`AITHER_ROOM_URL`) | `core_room_messages`, `core_room_post` |
| 8 | Native AI & Brain | `AitherNexus` + `awbrain` + `awm` | `http://127.0.0.1:8225` (`AITHER_NEXUS_URL`) | `core_brain_search`, `core_brain_ingest`, `core_brain_ontology`, `core_search` |
| + | Phone Twin | `adk.desk_bridge` | `http://127.0.0.1:47931/phone/*` | `core_phone_status`, `core_phone_apps`, `core_phone_open_app` |

## Safety & Governance (Fail-Closed Write Gate)

Every mutating external or destructive tool enforces an explicit **Decision Card / `awbac` approval gate**:

- `core_mail_send` — NEVER sends email silently; returns `{ok: false, requires_approval: true, decision_card: {...}}` until a verified approved `confirm_decision_id` is supplied.
- `core_room_post` — shared/company/broadcast posts require an approved `confirm_decision_id`.
- `core_files_delete` — file deletion requires an approved `confirm_decision_id` and blocks `/` and `$HOME`.
- `core_brain_ingest` — `personal` scope ingests locally; `company` / `company:<tenant>` scope requires an approved `confirm_decision_id`.

## Standalone CLI

```bash
python3 -m adk.core_workspace status --json
python3 -m adk.core_workspace search "architecture" --scope personal
python3 -m adk.core_workspace sync --status
python3 -m adk.core_workspace docs list
python3 -m adk.core_workspace files list
python3 -m adk.core_workspace calendar list
python3 -m adk.core_workspace mail status
python3 -m adk.core_workspace brain ontology
python3 -m adk.core_workspace phone status
```

## Validate & Dev Load

```bash
adk pack validate ./awpack/packs/core-workspace
adk pack dev ./awpack/packs/core-workspace
```
