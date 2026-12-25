# Aither Local Brain & Knowledge MCP Pack (`aither-brain-mcp`)

Standalone local-first knowledge base backed by SQLite FTS5 (0 cloud egress).
Works independently even when host `AitherRetrieval (:8171)` is paused, and
automatically excludes secret-shaped filenames (`.env`, `*.pem`, `provider_keys.json`).

## Tools (4)
- `brain_index_dir` — Incrementally index local docs/code into SQLite FTS5.
- `brain_search` — Ranked BM25 full-text search returning cited paths and snippets.
- `brain_status` — Inspect local DB stats and optional `:8171` / `:3403` companions.
- `brain_openaw_sync_plan` — Build an opt-in sync plan to `openaw.org` AitherOne Docs.
