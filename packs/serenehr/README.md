# SereneHR Sovereign HRIS Pack (`awpack/packs/serenehr`)

First-party AitherOS toolpack for [SereneHR](https://github.com/occupysaas/serenehr) — the
Apache-2.0, clean-room HRIS from the OccupySaaS community built to work with programs written
for BambooHR (`/api/v1/*`) while providing native HRIS endpoints (`/api/serenehr/1/*`).

## Tools (Python stdlib only)

| Tool | Endpoint(s) | Write Gate |
|---|---|---|
| `serenehr_directory` | `GET /api/v1/employees/directory`, `GET /api/serenehr/1/directory` | Read-only |
| `serenehr_employee_get` | `GET /api/v1/employees/{id}` | Read-only |
| `serenehr_time_off_query` | `GET /api/v1/employees/{employeeId}/time_off/calculator`, `GET /api/v1/time_off/requests`, `GET /api/v1/whos-out` | Read-only |
| `serenehr_time_off_decision` | `PUT /api/v1/employees/{employeeId}/time_off/request`, `PUT /api/v1/time_off/requests/{requestId}/status` | Fail-closed Decision Card |
| `serenehr_employee_onboard` | `POST /api/v1/employees` + SignXLine offer packet + Servidora W1 IT onboarding links | Fail-closed Decision Card |
| `serenehr_quadlet_render` | Secret-free Podman Quadlet + ZeroAuthy OIDC (`/api/serenehr/1/oidc/callback`) + tunnel snippet | Pure render |

## Security Invariants

- All mutating operations (`serenehr_time_off_decision`, `serenehr_employee_onboard`) fail closed
  until `approved=True` and a non-empty `decision_card_id` are supplied.
- Local fallback ledgers are stored with `0600` permissions inside a `0700` directory.
- Live HTTP calls enforce HTTPS-only URLs, block loopback/RFC1918/link-local/CGNAT/`::ffff:*`/cloud
  metadata hosts, refuse 3xx redirects (`_NoRedirectHandler`), cap responses at 2 MiB, and redact
  tokens from error messages.

## Quick Verification

```bash
pytest -q awpack/packs/serenehr/tests/test_serenehr.py
ruff check --isolated --line-length=100 --select=E,F,I,N,W --ignore=F821 awpack/packs/serenehr
```
