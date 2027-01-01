# DataWell Sovereign Lakehouse Pack (`awpack/packs/datawell`)

First-party AitherOS toolpack for [DataWell](https://github.com/occupysaas/datawell)
— the Apache-2.0 OccupySaaS Databricks-compatible lakehouse platform (Unity
Catalog, SQL Warehouse, notebooks, jobs, and MLflow on Go + PostgreSQL 18 + S3)
paired with ZeroAuthy OIDC SSO.

## Tools (7)
- `datawell_catalog_browse` — Browse Unity Catalog catalogs, schemas, and tables (`/api/2.1/unity-catalog/{catalogs,schemas,tables}`).
- `datawell_sql_query` — Safe parameterized read-only SQL execution (`/api/2.0/sql/statements`), rejecting DML/DDL/DCL, comments, and stacked queries.
- `datawell_notebooks_list_export` — List workspace notebooks or export source (`/api/2.0/workspace/{list,export}`) with path-traversal protection.
- `datawell_jobs_manage` — List jobs/runs and trigger runs (`/api/2.1/jobs/run-now`) behind fail-closed `DATAWELL_API_TOKEN` auth and Decision Card approval.
- `datawell_unity_permissions_audit` — Audit Unity Catalog grants (`/api/2.1/unity-catalog/permissions/*`) and flag broad principals or excessive privileges.
- `datawell_mlflow_experiments` — Search/summarize MLflow experiments and runs (`/api/2.0/mlflow/{experiments,runs}/search`).
- `datawell_suite_sync` — Dry-run or Decision-Card-gated analytics sync from OccupySaaS Hydra packs into DataWell (`0600` local audit receipt).

## Security Invariants
- Zero external dependencies (Python stdlib only) and zero hardcoded secrets.
- Fail-closed Decision Card approval on every mutation (`approved=True` + non-empty `decision_card_id`) plus fail-closed `DATAWELL_API_TOKEN` enforcement on live mutating calls.
- HTTPS-only live requests with `_NoRedirectHandler`, literal + DNS-resolved IP SSRF blocking (private, loopback, link-local, CGNAT, multicast, metadata), 2 MiB response cap, and secret redaction.
- Local fallback ledger persisted at `0600` inside a `0700` directory.
