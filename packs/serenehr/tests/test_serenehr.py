"""Tests for awpack/packs/serenehr (BambooHR-compatible + native SereneHR tools)."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

_PACK_DIR = Path(__file__).resolve().parents[1]
if str(_PACK_DIR) not in sys.path:
    sys.path.insert(0, str(_PACK_DIR))

import tools as serenehr_tools  # noqa: E402


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict[str, str] | None = None):
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: Any) -> None:
        return None


def test_ssrf_blocks_disallowed_urls() -> None:
    bad_urls = [
        "http://hr.example.com",
        "https://user:pass@hr.example.com",
        "https://127.0.0.1:8080",
        "https://10.0.0.5",
        "https://172.16.4.12",
        "https://192.168.1.50",
        "https://169.254.169.254",
        "https://100.64.0.10",
        "https://[::1]:8080",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:169.254.169.254]",
        "https://localhost:8080",
        "https://sub.localhost",
        "https://metadata.google.internal",
        "https://metadata.goog",
        "https://instance-data",
        "https://2130706433",
        "https://0x7f000001",
    ]
    for url in bad_urls:
        ok, _base, err = serenehr_tools._validate_base_url(url)
        assert not ok, f"Expected SSRF block for {url}"
        assert err

    ok, base, err = serenehr_tools._validate_base_url("https://hr.acme.example.com/")
    assert ok
    assert base == "https://hr.acme.example.com"
    assert err == ""


def test_no_redirect_handler_refuses_3xx() -> None:
    handler = serenehr_tools._NoRedirectHandler()
    req = urllib.request.Request("https://hr.acme.example.com/api/v1/employees/directory")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
    assert exc_info.value.code == 302
    assert "Redirects are disabled" in str(exc_info.value.reason)


def test_http_json_enforces_2mib_response_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    oversized = b"x" * (serenehr_tools._MAX_RESPONSE_BYTES + 16)

    class _FakeOpener:
        def open(self, _req: Any, timeout: float = 5.0) -> _FakeResponse:
            return _FakeResponse(oversized, status=200)

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _FakeOpener())
    ok, data, err = serenehr_tools._http_json(
        "https://hr.acme.example.com",
        "GET",
        "/api/v1/employees/directory",
    )
    assert not ok
    assert data is None
    assert "2 MiB" in err


def test_http_json_redacts_tokens_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "shr_live_secret_token_999"

    class _FakeOpener:
        def open(self, _req: Any, timeout: float = 5.0) -> Any:
            raise urllib.error.URLError(f"Bearer {secret} rejected by upstream")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _FakeOpener())
    ok, _data, err = serenehr_tools._http_json(
        "https://hr.acme.example.com",
        "GET",
        "/api/v1/employees/directory",
        api_token=secret,
    )
    assert not ok
    assert secret not in err
    assert "[REDACTED]" in err


def test_employee_onboard_decision_card_gate_and_cross_links(tmp_path: Path) -> None:
    ledger = tmp_path / "serenehr.json"
    pending = serenehr_tools.serenehr_employee_onboard(
        first_name="Ada",
        last_name="Lovelace",
        work_email="ada@acme.example",
        job_title="Staff Engineer",
        department="Engineering",
        hire_date="2027-01-15",
        ledger_path=str(ledger),
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending_approval"
    assert pending["requires_decision_card"] is True
    assert pending["mutated"] is False
    card_id = pending["card_id"]
    assert card_id.startswith("dc_serenehr_onb_")

    # Verify ledger is 0600 and no employee was written yet
    mode = stat.S_IMODE(os.stat(ledger).st_mode)
    assert mode == 0o600
    dir_before = serenehr_tools.serenehr_directory(ledger_path=str(ledger))
    assert dir_before["count"] == 0

    done = serenehr_tools.serenehr_employee_onboard(
        first_name="Ada",
        last_name="Lovelace",
        work_email="ada@acme.example",
        job_title="Staff Engineer",
        department="Engineering",
        hire_date="2027-01-15",
        signxline_packet_ref="signx_env_42",
        servidora_ticket_ref="SRVD-W1-0042",
        approved=True,
        decision_card_id=card_id,
        ledger_path=str(ledger),
    )
    assert done["ok"] is True
    assert done["status"] == "onboarded"
    assert done["mutated"] is True
    emp_id = done["employee"]["id"]
    links = done["onboarding_workflow"]["cross_suite_links"]
    assert links["signxline_packet_ref"] == "signx_env_42"
    assert links["servidora_ticket_ref"] == "SRVD-W1-0042"

    # Directory and employee_get return the onboarded person
    dir_after = serenehr_tools.serenehr_directory(department="Engineering", ledger_path=str(ledger))
    assert dir_after["count"] == 1
    emp = serenehr_tools.serenehr_employee_get(emp_id, ledger_path=str(ledger))
    assert emp["ok"] is True
    assert emp["employee"]["workEmail"] == "ada@acme.example"


def test_time_off_decision_card_gate_and_queries(tmp_path: Path) -> None:
    ledger = tmp_path / "serenehr.json"
    # Gate blocks unapproved request
    pending_req = serenehr_tools.serenehr_time_off_decision(
        action="request",
        employee_id="emp_101",
        time_off_type_id="1",
        start_date="2027-02-10",
        end_date="2027-02-12",
        status="requested",
        amount=24,
        note="Winter break",
        ledger_path=str(ledger),
    )
    assert pending_req["requires_decision_card"] is True
    assert pending_req["mutated"] is False

    # Approved request writes to ledger
    created = serenehr_tools.serenehr_time_off_decision(
        action="request",
        employee_id="emp_101",
        time_off_type_id="1",
        start_date="2027-02-10",
        end_date="2027-02-12",
        status="requested",
        amount=24,
        approved=True,
        decision_card_id=pending_req["card_id"],
        ledger_path=str(ledger),
    )
    assert created["ok"] is True
    assert created["mutated"] is True
    req_id = created["request"]["id"]

    # Gate blocks unapproved approval decision
    pending_dec = serenehr_tools.serenehr_time_off_decision(
        action="decide",
        request_id=req_id,
        status="approved",
        note="Enjoy!",
        ledger_path=str(ledger),
    )
    assert pending_dec["requires_decision_card"] is True
    assert pending_dec["mutated"] is False

    # Approved decision transitions status and populates whos_out
    decided = serenehr_tools.serenehr_time_off_decision(
        action="decide",
        request_id=req_id,
        status="approved",
        note="Enjoy!",
        approved=True,
        decision_card_id=pending_dec["card_id"],
        ledger_path=str(ledger),
    )
    assert decided["ok"] is True
    assert decided["status"] == "approved"

    whos = serenehr_tools.serenehr_time_off_query(
        mode="whos_out",
        start_date="2027-02-01",
        end_date="2027-02-28",
        ledger_path=str(ledger),
    )
    assert whos["ok"] is True
    assert whos["count"] == 1
    assert whos["items"][0]["id"] == req_id


def test_live_api_exact_openapi_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[tuple[str, str]] = []

    class _FakeOpener:
        def open(self, req: urllib.request.Request, timeout: float = 5.0) -> _FakeResponse:
            seen.append((req.get_method(), req.full_url))
            if "/employees/directory" in req.full_url:
                body = {"employees": [{"id": "7", "firstName": "Grace", "department": "Eng"}]}
            elif "/time_off/calculator" in req.full_url:
                body = [{"timeOffType": "1", "name": "Vacation", "balance": "80.00"}]
            elif "/time_off/requests/55/status" in req.full_url:
                body = {"ok": True}
            else:
                body = {"id": "7", "firstName": "Grace"}
            return _FakeResponse(json.dumps(body).encode("utf-8"), status=200)

    monkeypatch.setattr(urllib.request, "build_opener", lambda *_a: _FakeOpener())

    d = serenehr_tools.serenehr_directory(serenehr_url="https://hr.acme.example.com")
    assert d["ok"] is True and d["source"] == "live" and d["count"] == 1

    e = serenehr_tools.serenehr_employee_get(
        "7",
        fields=["firstName", "lastName"],
        serenehr_url="https://hr.acme.example.com",
    )
    assert e["ok"] is True and e["employee"]["id"] == "7"

    b = serenehr_tools.serenehr_time_off_query(
        mode="balances",
        employee_id="7",
        end_date="2027-06-01",
        precision=2,
        serenehr_url="https://hr.acme.example.com",
    )
    assert b["ok"] is True and b["items"][0]["name"] == "Vacation"

    dec = serenehr_tools.serenehr_time_off_decision(
        action="decide",
        request_id="55",
        status="approved",
        note="Approved",
        approved=True,
        decision_card_id="dc_serenehr_to_1",
        serenehr_url="https://hr.acme.example.com",
        ledger_path=str(tmp_path / "l.json"),
    )
    assert dec["ok"] is True and dec["live_synced"] is True

    dir_url = "https://hr.acme.example.com/api/v1/employees/directory?onlyCurrent=true"
    assert ("GET", dir_url) in seen
    assert any("/api/v1/employees/7?" in u and "fields=firstName%2ClastName" in u for _, u in seen)
    assert any(
        "/api/v1/employees/7/time_off/calculator?" in u and "end=2027-06-01" in u for _, u in seen
    )
    assert ("PUT", "https://hr.acme.example.com/api/v1/time_off/requests/55/status") in seen


def test_quadlet_render_zero_secrets_and_real_env_vars() -> None:
    res = serenehr_tools.serenehr_quadlet_render(
        hostname="hr.acme.example.com",
        listen_port=8084,
        oidc_issuer="https://zeroauthy.acme.example.com",
        time_zone="America/Denver",
        currency="USD",
    )
    assert res["ok"] is True
    assert res["oidc_callback_url"] == "https://hr.acme.example.com/api/serenehr/1/oidc/callback"
    unit = res["units"]["aither-serenehr.container"]
    assert "ReadOnly=true" in unit
    assert "DropCapability=ALL" in unit
    assert "NoNewPrivileges=true" in unit
    assert "SERENEHR_TIME_ZONE=America/Denver" in unit
    assert "SERENEHR_CURRENCY=USD" in unit
    assert "SERENEHR_OIDC_ISSUER=https://zeroauthy.acme.example.com/" in unit
    env_ex = res["units"]["aither-serenehr.env.example"]
    assert "<SET_FROM_SECRET_STORE>" in env_ex
    assert "SERENEHR_DATABASE_URL=" in env_ex

    bad = serenehr_tools.serenehr_quadlet_render(time_zone="Local")
    assert bad["ok"] is False


def test_pack_validate_and_dev_load() -> None:
    repo_root = _PACK_DIR.parents[2]
    awdk_dir = repo_root / "awdk"
    if awdk_dir.is_dir() and str(awdk_dir) not in sys.path:
        sys.path.insert(0, str(awdk_dir))

    from adk import pack_author

    val = pack_author.validate(_PACK_DIR, community=False)
    assert val.ok, f"validate failed: {val.findings}"

    loaded = pack_author.dev_load(_PACK_DIR)
    assert loaded.ok, f"dev_load failed: {loaded.error}"
    assert loaded.registered == 6
    assert sorted(loaded.tool_names) == sorted(
        [
            "serenehr_directory",
            "serenehr_employee_get",
            "serenehr_time_off_query",
            "serenehr_time_off_decision",
            "serenehr_employee_onboard",
            "serenehr_quadlet_render",
        ]
    )

