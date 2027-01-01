"""Unit tests for awpack/packs/datawell."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import socket
import stat
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent.parent


def _load_tools():
    spec = importlib.util.spec_from_file_location(
        "awpack_datawell_tools_test",
        PACK_DIR / "tools.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_datawell_pack_validates_and_registers_all_7_tools():
    from adk.pack_author import dev_load, validate

    rep = validate(PACK_DIR)
    assert rep.ok, [str(f) for f in rep.findings]

    loaded = dev_load(PACK_DIR)
    assert loaded.ok, loaded.error
    expected = {
        "datawell_catalog_browse",
        "datawell_sql_query",
        "datawell_notebooks_list_export",
        "datawell_jobs_manage",
        "datawell_unity_permissions_audit",
        "datawell_mlflow_experiments",
        "datawell_suite_sync",
    }
    assert expected == set(loaded.tool_names), loaded.tool_names


def test_datawell_catalog_and_safe_sql_query(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "datawell.json"
    ledger.write_text(
        json.dumps(
            {
                "catalogs": [{"name": "main"}],
                "schemas": [{"catalog_name": "main", "name": "hydra_sync"}],
                "tables": [
                    {
                        "catalog_name": "main",
                        "schema_name": "hydra_sync",
                        "name": "deals_snapshot",
                        "sample_rows": [{"deal_id": "d1", "value_usd": 50000}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    cats = tools.datawell_catalog_browse(level="catalogs", ledger_path=str(ledger))
    assert cats["ok"] is True and cats["count"] == 1

    tbls = tools.datawell_catalog_browse(
        level="tables", catalog="main", schema="hydra_sync", ledger_path=str(ledger)
    )
    assert tbls["ok"] is True and tbls["count"] == 1

    ok_q = tools.datawell_sql_query(
        statement="SELECT deal_id, value_usd FROM deals_snapshot WHERE stage = :stage",
        parameters={"stage": "proposal"},
        ledger_path=str(ledger),
    )
    assert ok_q["ok"] is True
    assert ok_q["row_count"] == 1
    assert ok_q["parameters"][0]["name"] == "stage"

    # Reject DML/DDL, stacked queries, and SQL comments
    for bad_sql in (
        "DROP TABLE deals_snapshot",
        "DELETE FROM deals_snapshot WHERE 1=1",
        "SELECT 1; DROP TABLE deals_snapshot",
        "SELECT * FROM deals_snapshot -- bypass",
        "SELECT * FROM deals_snapshot /* block */",
        "INSERT INTO deals_snapshot VALUES (1)",
    ):
        res = tools.datawell_sql_query(statement=bad_sql, ledger_path=str(ledger))
        assert res["ok"] is False, f"Should have rejected: {bad_sql}"

    # Reject non-finite floats (NaN / Inf) in SQL parameters
    for bad_val in (float("nan"), float("inf"), float("-inf")):
        bad_param = tools.datawell_sql_query(
            statement="SELECT * FROM deals_snapshot WHERE value_usd > :min_val",
            parameters={"min_val": bad_val},
            ledger_path=str(ledger),
        )
        assert bad_param["ok"] is False
        assert "finite" in bad_param["error"]


def test_datawell_notebooks_and_path_traversal_guard(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "datawell.json"
    ledger.write_text(
        json.dumps(
            {
                "notebooks": [
                    {"path": "/Shared/hydra_kpi", "language": "PYTHON", "source": "print('ok')"}
                ]
            }
        ),
        encoding="utf-8",
    )

    listed = tools.datawell_notebooks_list_export(
        action="list", path="/Shared", ledger_path=str(ledger)
    )
    assert listed["ok"] is True and listed["count"] == 1

    exported = tools.datawell_notebooks_list_export(
        action="export", path="/Shared/hydra_kpi", ledger_path=str(ledger)
    )
    assert exported["ok"] is True
    assert exported["notebook"]["language"] == "PYTHON"

    bad = tools.datawell_notebooks_list_export(
        action="export", path="/Shared/../../etc/passwd", ledger_path=str(ledger)
    )
    assert bad["ok"] is False


def test_datawell_jobs_decision_card_and_fail_closed_auth(tmp_path, monkeypatch):
    tools = _load_tools()
    ledger = tmp_path / "datawell.json"

    # Unapproved trigger produces pending Decision Card and 0600 ledger
    bad_run_param = tools.datawell_jobs_manage(
        action="trigger",
        job_id="job_42",
        run_params={"threshold": float("nan")},
        approved=False,
        ledger_path=str(ledger),
    )
    assert bad_run_param["ok"] is False
    assert "finite" in bad_run_param["error"]

    pending = tools.datawell_jobs_manage(
        action="trigger",
        job_id="job_42",
        run_params={"env": "prod"},
        approved=False,
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending_approval"
    assert pending["requires_decision_card"] is True
    assert pending["mutated"] is False
    assert stat.S_IMODE(os.stat(ledger).st_mode) == 0o600

    # Local approved trigger succeeds
    triggered = tools.datawell_jobs_manage(
        action="trigger",
        job_id="job_42",
        approved=True,
        decision_card_id="dc_dw_1",
        ledger_path=str(ledger),
    )
    assert triggered["ok"] is True
    assert triggered["mutated"] is True
    assert triggered["run"]["job_id"] == "job_42"

    # Live trigger MUST fail closed if DATAWELL_API_TOKEN is missing
    monkeypatch.delenv("DATAWELL_API_TOKEN", raising=False)
    monkeypatch.delenv("DATABRICKS_TOKEN", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    no_auth = tools.datawell_jobs_manage(
        action="trigger",
        job_id="job_42",
        approved=True,
        decision_card_id="dc_dw_2",
        datawell_url="https://datawell.example.com",
        ledger_path=str(ledger),
    )
    assert no_auth["ok"] is False
    assert "Fail-closed auth" in no_auth["error"]


def test_datawell_permissions_audit_mlflow_and_suite_sync(tmp_path):
    tools = _load_tools()
    ledger = tmp_path / "datawell.json"
    ledger.write_text(
        json.dumps(
            {
                "permissions": {
                    "catalog:main": [
                        {"principal": "account users", "privileges": ["ALL_PRIVILEGES"]},
                        {"principal": "data-eng", "privileges": ["USE_CATALOG", "SELECT"]},
                    ]
                },
                "experiments": [{"experiment_id": "exp_1", "name": "churn-model"}],
                "mlflow_runs": [{"run_id": "r1", "experiment_id": "exp_1", "status": "FINISHED"}],
            }
        ),
        encoding="utf-8",
    )

    audit = tools.datawell_unity_permissions_audit(
        securable_type="catalog", full_name="main", ledger_path=str(ledger)
    )
    assert audit["ok"] is True
    assert audit["compliant"] is False
    rules = {f["rule"] for f in audit["findings"]}
    assert "broad_principal" in rules
    assert "excessive_privilege" in rules

    exps = tools.datawell_mlflow_experiments(action="list_experiments", ledger_path=str(ledger))
    assert exps["ok"] is True and exps["count"] == 1
    runs = tools.datawell_mlflow_experiments(
        action="list_runs", experiment_id="exp_1", ledger_path=str(ledger)
    )
    assert runs["ok"] is True and runs["count"] == 1

    dry = tools.datawell_suite_sync(source_pack="greetwell", dry_run=True, ledger_path=str(ledger))
    assert dry["ok"] is True and dry["mutated"] is False
    assert dry["target_table"] == "main.hydra_sync.greetwell_snapshot"

    sync_pending = tools.datawell_suite_sync(
        source_pack="greetwell", dry_run=False, approved=False, ledger_path=str(ledger)
    )
    assert sync_pending["status"] == "pending_approval" and sync_pending["mutated"] is False

    sync_ok = tools.datawell_suite_sync(
        source_pack="greetwell",
        dry_run=False,
        approved=True,
        decision_card_id="dc_sync_1",
        ledger_path=str(ledger),
    )
    assert sync_ok["ok"] is True and sync_ok["mutated"] is True


def test_datawell_ssrf_dns_rebinding_and_live_https(monkeypatch):
    tools = _load_tools()

    # Block http, loopback, metadata, CGNAT, and DNS rebinding to RFC1918
    for bad_url in (
        "http://datawell.example.com",
        "https://127.0.0.1:8443",
        "https://100.64.0.5",
        "https://metadata.google.internal",
        "https://user:pass@datawell.example.com",
    ):
        res = tools.datawell_catalog_browse(datawell_url=bad_url)
        assert res["ok"] is False

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.12", port))
        ],
    )
    rebind = tools.datawell_catalog_browse(datawell_url="https://rebind.example.com")
    assert rebind["ok"] is False
    assert "Refused disallowed" in rebind["error"]

    # Mock public DNS + live HTTPS response
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    monkeypatch.setenv("DATAWELL_API_TOKEN", "dw_test_token_123")

    class _FakeResp:
        def __init__(self, payload: dict):
            self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

        def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    class _FakeOpener:
        def open(self, req, timeout=5.0):
            assert req.headers.get("Authorization") == "Bearer dw_test_token_123"
            return _FakeResp({"catalogs": [{"name": "prod_lakehouse"}]})

    monkeypatch.setattr(tools.urllib.request, "build_opener", lambda *a: _FakeOpener())
    live = tools.datawell_catalog_browse(datawell_url="https://datawell.example.com")
    assert live["ok"] is True
    assert live["source"] == "live"
    assert live["items"][0]["name"] == "prod_lakehouse"

    # Reject CR/LF/NUL control characters in DATAWELL_API_TOKEN fail-closed
    monkeypatch.setenv("DATAWELL_API_TOKEN", "bad_tok\r\nX-Injected: 1")
    bad_tok = tools.datawell_catalog_browse(datawell_url="https://datawell.example.com")
    assert bad_tok["ok"] is False
    assert "control characters" in bad_tok["error"]
