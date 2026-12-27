"""Unit, security, and loader tests for the ``proton-dev`` first-party awdk pack."""

from __future__ import annotations

import ast
import io
import json
import subprocess
import sys
import time
import urllib.error
from dataclasses import dataclass
from importlib import util
from pathlib import Path
from typing import Any

import pytest
import yaml

PACK_DIR = Path(__file__).resolve().parents[1]
_REPO_AWDK = PACK_DIR.parents[2] / "awdk"
if _REPO_AWDK.is_dir() and str(_REPO_AWDK) not in sys.path:
    sys.path.insert(0, str(_REPO_AWDK))

EXPECTED_TOOLS = {
    "proton_pass_status",
    "proton_pass_list",
    "proton_pass_get_secret",
    "proton_pass_mirror_sync",
    "proton_pass_agent_audit",
    "proton_drive_list",
    "proton_drive_upload",
    "proton_escrow_status",
    "proton_lumo_chat",
}


def _load_pack_module(name: str, filename: str):
    spec = util.spec_from_file_location(name, PACK_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _cp(
    args: list[str],
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=args,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


# ── Manifest, PKA001-PKA009, Loader & Python 3.10 AST ──────────────────────────


def test_pka_validate_dev_load_and_build(tmp_path: Path) -> None:
    from adk import pack_author

    rep = pack_author.validate(PACK_DIR, community=True)
    assert rep.ok, f"PKA findings: {[str(f) for f in rep.findings]}"
    assert rep.exit_code == 0
    assert rep.manifest["id"] == "proton-dev"
    assert rep.manifest["tier"] == "free"
    assert rep.manifest["category"] == "tool_packs"

    dev = pack_author.dev_load(PACK_DIR)
    assert dev.ok, dev.error
    assert dev.registered == 9
    assert set(dev.tool_names) == EXPECTED_TOOLS

    built = pack_author.build(PACK_DIR, tmp_path / "dist")
    assert built.tarball.is_file()
    assert (tmp_path / "dist" / f"{built.tarball.name}.sha256").is_file()
    assert built.files >= 6


def test_register_guards_each_tool_independently() -> None:
    pkg = _load_pack_module("proton_dev_init_test", "__init__.py")
    registered: list[str] = []

    class _FlakyRegistry:
        def register_function(self, fn):
            if fn.__name__ == "proton_lumo_chat":
                raise RuntimeError("simulated single-tool failure")
            registered.append(fn.__name__)

    count = pkg.register(_FlakyRegistry())
    assert count == 8
    assert set(registered) == EXPECTED_TOOLS - {"proton_lumo_chat"}


def test_pack_yaml_matches_tools_and_schema() -> None:
    data = yaml.safe_load((PACK_DIR / "pack.yaml").read_text(encoding="utf-8"))
    assert data["id"] == "proton-dev"
    assert data["version"] == "0.1.0"
    assert data["tier"] == "free"
    assert data["status"] in ("published", "preview", "internal")
    assert set(data["tools"]) == EXPECTED_TOOLS
    assert (PACK_DIR / "persona.md").is_file()
    assert (PACK_DIR / "README.md").is_file()


def test_python_310_ast_compatibility() -> None:
    for py_file in sorted(PACK_DIR.rglob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_file), feature_version=(3, 10))
        assert tree is not None
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "UTC":
                raise AssertionError(f"Python 3.11+ .UTC attribute used in {py_file}:{node.lineno}")
            if isinstance(node, ast.ImportFrom) and node.module == "datetime":
                imported = {alias.name for alias in node.names}
                assert "UTC" not in imported, (
                    f"Python 3.11+ datetime.UTC import in {py_file}:{node.lineno}"
                )


# ── proton_pass_status ─────────────────────────────────────────────────────────


def test_proton_pass_status_healthy_and_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    tools = _load_pack_module("proton_dev_tools_status", "tools.py")
    monkeypatch.setattr(tools, "_find_pass_cli", lambda: "/usr/bin/pass-cli")
    monkeypatch.delenv("PROTON_PASS_MIRROR_VAULT", raising=False)
    monkeypatch.delenv("PROTON_PASS_BREAKGLASS_VAULT", raising=False)

    exp_ts = int(time.time() + 180 * 86400)
    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], *, env: dict[str, str], timeout: float = 45.0):
        calls.append(cmd)
        assert env["PROTON_PASS_DISABLE_TELEMETRY"] == "1"
        assert env["PROTON_PASS_NO_UPDATE_CHECK"] == "1"
        if cmd[1] == "--version":
            return _cp(cmd, 0, "Proton Pass CLI 2.8.2 (test)\n")
        if cmd[1:3] == ["info", "--output"]:
            return _cp(cmd, 0, json.dumps({
                "username": "alice",
                "email": "alice@example.org",
                "release_track": "stable",
                "session_has_lock": False,
            }))
        if cmd[1:3] == ["vault", "list"]:
            return _cp(cmd, 0, json.dumps({
                "vaults": [
                    {"name": "AitherSecrets-Mirror", "share_id": "s1"},
                    {"name": "Aither-Breakglass", "share_id": "s2"},
                ]
            }))
        if cmd[1:3] == ["agent", "list"]:
            return _cp(cmd, 0, json.dumps([
                {
                    "pat_id": "opaque-pat-id-must-not-leak",
                    "name": "aither-secrets-mirror",
                    "expire_time": exp_ts,
                }
            ]))
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(tools, "_run_subprocess", _fake_run)
    raw = tools.proton_pass_status()
    out = json.loads(raw)

    assert out["ok"] is True
    assert out["session_active"] is True
    assert out["vault_count"] == 2
    assert out["agent_count"] == 1
    assert out["agents"][0]["name"] == "aither-secrets-mirror"
    assert 179.0 <= out["agents"][0]["days_remaining"] <= 180.5
    assert out["agents"][0]["status"] == "healthy"
    assert "opaque-pat-id-must-not-leak" not in raw
    assert out["separation_of_duties"]["ok"] is True


def test_proton_pass_status_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    tools = _load_pack_module("proton_dev_tools_status_missing", "tools.py")
    monkeypatch.setattr(tools, "_find_pass_cli", lambda: None)
    out = json.loads(tools.proton_pass_status())
    assert out["ok"] is False
    assert out["installed"] is False


# ── proton_pass_list ───────────────────────────────────────────────────────────


def test_proton_pass_list_vaults_and_safe_item_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    tools = _load_pack_module("proton_dev_tools_list", "tools.py")
    monkeypatch.setattr(tools, "_find_pass_cli", lambda: "/usr/bin/pass-cli")
    seen_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], *, env: dict[str, str], timeout: float = 45.0):
        seen_cmds.append(cmd)
        assert "--show-secrets" not in cmd
        if cmd[1:3] == ["vault", "list"]:
            return _cp(cmd, 0, json.dumps({
                "vaults": [
                    {"name": "AitherSecrets-Mirror", "share_id": "share-m"},
                    {"name": "Aither-Breakglass", "share_id": "share-bg"},
                ]
            }))
        if cmd[1:3] == ["item", "list"]:
            # Simulate an upstream payload that accidentally contains sensitive fields;
            # proton_pass_list MUST strip every sensitive field.
            return _cp(cmd, 0, json.dumps({
                "items": [
                    {
                        "item_id": "item-1",
                        "share_id": "share-m",
                        "state": "active",
                        "content": {
                            "title": "API_CRED",
                            "note": "TOP_SECRET_NOTE_VALUE",
                            "content": {
                                "Login": {
                                    "item_username": "svc-user",
                                    "password": "SUPER_SECRET_PASSWORD_VALUE",
                                    "totp_uri": "otpauth://totp/secret",
                                    "urls": ["https://example.org"],
                                }
                            },
                            "extra_fields": [
                                {"name": "value", "content": {"Hidden": "HIDDEN_SECRET_999"}},
                                {"name": "sha256", "content": {"Text": "abcd1234"}},
                            ],
                        },
                    }
                ]
            }))
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(tools, "_run_subprocess", _fake_run)

    vault_out = json.loads(tools.proton_pass_list())
    assert vault_out["ok"] is True
    assert vault_out["mode"] == "vaults"
    assert vault_out["count"] == 2
    assert vault_out["vaults"][1]["is_breakglass"] is True

    items_raw = tools.proton_pass_list(vault="AitherSecrets-Mirror")
    items_out = json.loads(items_raw)
    assert items_out["ok"] is True
    assert items_out["mode"] == "items"
    assert items_out["count"] == 1
    item = items_out["items"][0]
    assert item["title"] == "API_CRED"
    assert item["username"] == "svc-user"
    assert item["field_names"] == ["value", "sha256"]
    for leaked in (
        "SUPER_SECRET_PASSWORD_VALUE",
        "TOP_SECRET_NOTE_VALUE",
        "HIDDEN_SECRET_999",
        "otpauth://totp/secret",
    ):
        assert leaked not in items_raw


# ── proton_pass_get_secret ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "bad_uri",
    [
        "pass://Aither-Breakglass/AWSEAL_SIGNING_KEY/value",
        "pass://aither-breakglass/ROOT_KEY_ESCROW_PASSPHRASE/value",
        "pass://Aither%2DBreakglass/AWSEAL_SIGNING_KEY/value",
    ],
)
def test_proton_pass_get_secret_hard_refuses_breakglass(
    monkeypatch: pytest.MonkeyPatch,
    bad_uri: str,
) -> None:
    tools = _load_pack_module("proton_dev_tools_bg", "tools.py")
    monkeypatch.delenv("PROTON_PASS_BREAKGLASS_VAULT", raising=False)

    def _must_not_run(*_args, **_kwargs):
        raise AssertionError("pass-cli must NEVER be invoked for break-glass vaults")

    monkeypatch.setattr(tools, "_run_subprocess", _must_not_run)
    out = json.loads(tools.proton_pass_get_secret(bad_uri, reason="routine check"))
    assert out["ok"] is False
    assert out["policy_denied"] is True
    assert "break-glass" in out["error"].lower()


def test_proton_pass_get_secret_hard_refuses_custom_breakglass_env_and_share_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tools = _load_pack_module("proton_dev_tools_bg_env", "tools.py")
    monkeypatch.setenv("PROTON_PASS_BREAKGLASS_VAULT", "Ops-Root-Breakglass")
    monkeypatch.setattr(tools, "_find_pass_cli", lambda: "/usr/bin/pass-cli")

    def _must_not_run(*_args, **_kwargs):
        raise AssertionError("pass-cli must NEVER be invoked for custom break-glass vault")

    monkeypatch.setattr(tools, "_run_subprocess", _must_not_run)
    denied = json.loads(
        tools.proton_pass_get_secret(
            "pass://Ops-Root-Breakglass/ROOT_KEY/value",
            reason="audit test",
        )
    )
    assert denied["ok"] is False
    assert denied["policy_denied"] is True

    # Also prove share_id alias for break-glass is refused before item view!
    bg_share_id = "synthetic-breakglass-share-id-for-unit-test-00000000=="
    called_cmds: list[list[str]] = []

    def _fake_vault_lookup(cmd: list[str], *, env: dict[str, str], timeout: float = 45.0):
        called_cmds.append(cmd)
        if cmd[1:3] == ["vault", "list"]:
            return _cp(cmd, 0, json.dumps({
                "vaults": [
                    {"name": "Ops-Root-Breakglass", "share_id": bg_share_id, "vault_id": "v-bg"}
                ]
            }))
        raise AssertionError(f"item view must never run for break-glass share_id: {cmd}")

    monkeypatch.setattr(tools, "_run_subprocess", _fake_vault_lookup)
    denied_sid = json.loads(
        tools.proton_pass_get_secret(
            f"pass://{bg_share_id}/item-id-1/value",
            reason="share id test",
        )
    )
    assert denied_sid["ok"] is False
    assert denied_sid["policy_denied"] is True
    assert len(called_cmds) == 1 and called_cmds[0][1:3] == ["vault", "list"]


def test_proton_pass_get_secret_reason_validation_and_env_propagation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tools = _load_pack_module("proton_dev_tools_get", "tools.py")
    monkeypatch.setattr(tools, "_find_pass_cli", lambda: "/usr/bin/pass-cli")
    monkeypatch.delenv("PROTON_PASS_BREAKGLASS_VAULT", raising=False)

    # Empty and overly long reasons refused without running pass-cli.
    empty_res = json.loads(
        tools.proton_pass_get_secret("pass://AitherSecrets-Mirror/MY_KEY/value", reason="   ")
    )
    assert empty_res["ok"] is False
    assert empty_res["policy_denied"] is True

    long_res = json.loads(
        tools.proton_pass_get_secret("pass://AitherSecrets-Mirror/MY_KEY/value", reason="x" * 301)
    )
    assert long_res["ok"] is False
    assert long_res["policy_denied"] is True

    # Malformed URI refused (must specify 3 parts: vault/item/field).
    bad_uri_res = json.loads(
        tools.proton_pass_get_secret("pass://AitherSecrets-Mirror/MY_KEY", reason="missing field")
    )
    assert bad_uri_res["ok"] is False

    # Valid read: reason passed ONLY in env (PROTON_PASS_AGENT_REASON), zero secrets in argv.
    secret_val = "demo-mirror-secret-val-42"
    captured: dict[str, Any] = {}

    def _fake_view(cmd: list[str], *, env: dict[str, str], timeout: float = 45.0):
        captured["cmd"] = list(cmd)
        captured["env"] = dict(env)
        return _cp(cmd, 0, json.dumps({"value": secret_val}))

    monkeypatch.setattr(tools, "_run_subprocess", _fake_view)
    res = json.loads(
        tools.proton_pass_get_secret(
            "pass://AitherSecrets-Mirror/MY_KEY/value",
            reason="Verify webhook signing secret during release",
        )
    )
    assert res["ok"] is True
    assert res["value"] == secret_val
    assert res["vault"] == "AitherSecrets-Mirror"
    assert res["item"] == "MY_KEY"
    assert res["field"] == "value"
    assert len(res["sha256_prefix"]) == 12
    assert (
        captured["env"]["PROTON_PASS_AGENT_REASON"]
        == "Verify webhook signing secret during release"
    )
    assert secret_val not in " ".join(captured["cmd"])
    assert "--pat" not in captured["cmd"]
    assert "Verify webhook" not in " ".join(captured["cmd"])


# ── proton_pass_mirror_sync ────────────────────────────────────────────────────


def test_proton_pass_mirror_sync_returns_redacted_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tools = _load_pack_module("proton_dev_tools_sync", "tools.py")
    captured_kwargs: dict[str, Any] = {}

    @dataclass
    class _FakeOutcome:
        payload: dict[str, Any]

        def to_dict(self) -> dict[str, Any]:
            return dict(self.payload)

    def _fake_sync_targets(*, dry_run: bool = False, target_filter: str | None = None, **_kw):
        captured_kwargs["dry_run"] = dry_run
        captured_kwargs["target_filter"] = target_filter
        return [
            _FakeOutcome({
                "vault_key": "DEMO_API_KEY",
                "target_kind": "proton_pass",
                "destination": "AitherSecrets-Mirror",
                "target_name": "DEMO_API_KEY",
                "provider": "generic",
                "status": "DRY_RUN_OK",
                "scope_status": "UNCHECKED",
                "scopes": "present (non-empty)",
                "message": "would sync (dry-run)",
                # Deliberately inject a forbidden key to prove scrubbing strips it.
                "value": "MUST_NEVER_LEAK_OUT",
            })
        ]

    import sys
    import types

    fake_sync_pkg = types.ModuleType("adk.sync")
    fake_targets_mod = types.ModuleType("adk.sync.targets")
    fake_targets_mod.sync_targets = _fake_sync_targets  # type: ignore[attr-defined]
    fake_sync_pkg.targets = fake_targets_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "adk.sync", fake_sync_pkg)
    monkeypatch.setitem(sys.modules, "adk.sync.targets", fake_targets_mod)
    raw = tools.proton_pass_mirror_sync()
    out = json.loads(raw)

    assert captured_kwargs == {"dry_run": True, "target_filter": "proton_pass"}
    assert out["ok"] is True
    assert out["dry_run"] is True
    assert out["total"] == 1
    assert out["counts"]["dry_run_ok"] == 1
    assert "MUST_NEVER_LEAK_OUT" not in raw
    assert "value" not in out["outcomes"][0]


# ── proton_pass_agent_audit ────────────────────────────────────────────────────


def test_proton_pass_agent_audit_summarizes_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    tools = _load_pack_module("proton_dev_tools_audit", "tools.py")
    monkeypatch.setattr(tools, "_find_pass_cli", lambda: "/usr/bin/pass-cli")

    def _fake_run(cmd: list[str], *, env: dict[str, str], timeout: float = 45.0):
        assert cmd == [
            "/usr/bin/pass-cli",
            "agent",
            "monitor",
            "aither-secrets-mirror",
            "--output",
            "json",
        ]
        return _cp(cmd, 0, json.dumps([
            {
                "action": "item_view",
                "reason": "AitherSecrets automated mirror sync",
                "timestamp": "2026-12-18T15:30:00Z",
                "secret": "MUST_BE_SCRUBBED",
            },
            {
                "action": "item_create",
                "reason": "AitherSecrets automated mirror sync",
                "timestamp": "2026-12-18T15:31:00Z",
            },
        ]))

    monkeypatch.setattr(tools, "_run_subprocess", _fake_run)
    raw = tools.proton_pass_agent_audit()
    out = json.loads(raw)
    assert out["ok"] is True
    assert out["entry_count"] == 2
    assert out["actions_breakdown"] == {"item_view": 1, "item_create": 1}
    assert out["latest_timestamp"] == "2026-12-18T15:31:00Z"
    assert "MUST_BE_SCRUBBED" not in raw


# ── proton_drive_list & proton_drive_upload ────────────────────────────────────


def test_proton_drive_list_defaults_pass_store_and_parses_nodes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tools = _load_pack_module("proton_dev_tools_dlist", "tools.py")
    monkeypatch.setattr(tools, "_find_proton_drive", lambda: "/usr/bin/proton-drive")
    monkeypatch.delenv("PROTON_DRIVE_CREDENTIALS_STORE", raising=False)
    monkeypatch.delenv("AITHER_PROTON_DRIVE_CREDENTIALS_STORE", raising=False)

    def _fake_run(cmd: list[str], *, env: dict[str, str], timeout: float = 60.0):
        assert cmd == ["/usr/bin/proton-drive", "filesystem", "list", "/my-files", "--json"]
        assert env["PROTON_DRIVE_CREDENTIALS_STORE"] == "pass"
        return _cp(cmd, 0, json.dumps([
            {
                "uid": "uid-1",
                "name": {"ok": True, "value": "AitherEscrow"},
                "type": "folder",
                "isShared": False,
                "creationTime": "2026-12-18T15:37:48.000Z",
                "modificationTime": "2026-12-18T15:37:48.000Z",
            }
        ]))

    monkeypatch.setattr(tools, "_run_subprocess", _fake_run)
    out = json.loads(tools.proton_drive_list())
    assert out["ok"] is True
    assert out["credentials_store"] == "pass"
    assert out["count"] == 1
    assert out["entries"][0]["name"] == "AitherEscrow"
    assert out["entries"][0]["type"] == "folder"

    # Path traversal refused.
    bad = json.loads(tools.proton_drive_list("/my-files/../etc"))
    assert bad["ok"] is False


def test_proton_drive_upload_flags_sha256_and_missing_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    tools = _load_pack_module("proton_dev_tools_dup", "tools.py")
    monkeypatch.setattr(tools, "_find_proton_drive", lambda: "/usr/bin/proton-drive")
    monkeypatch.delenv("PROTON_DRIVE_CREDENTIALS_STORE", raising=False)

    missing = json.loads(tools.proton_drive_upload(str(tmp_path / "nope.bin")))
    assert missing["ok"] is False

    sample = tmp_path / "root-keys.enc"
    sample.write_bytes(b"encrypted-escrow-payload")

    def _fake_run(cmd: list[str], *, env: dict[str, str], timeout: float = 180.0):
        assert env["PROTON_DRIVE_CREDENTIALS_STORE"] == "pass"
        assert cmd == [
            "/usr/bin/proton-drive",
            "filesystem",
            "upload",
            "--folder-conflict-strategy",
            "merge",
            "--file-conflict-strategy",
            "create-new-revision",
            str(sample),
            "/my-files/AitherEscrow",
            "--json",
        ]
        return _cp(cmd, 0, json.dumps({"uploadedItems": 1, "failedItems": 0}))

    monkeypatch.setattr(tools, "_run_subprocess", _fake_run)
    out = json.loads(tools.proton_drive_upload(str(sample)))
    assert out["ok"] is True
    assert out["filename"] == "root-keys.enc"
    assert len(out["sha256"]) == 64
    assert out["conflict_strategy"] == {
        "folder": "merge",
        "file": "create-new-revision",
    }


# ── proton_escrow_status ───────────────────────────────────────────────────────


def test_proton_escrow_status_runs_rke004_and_sk004_non_destructively(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tools = _load_pack_module("proton_dev_tools_escrow", "tools.py")
    monkeypatch.delenv("PROTON_DRIVE_CREDENTIALS_STORE", raising=False)
    seen_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], *, env: dict[str, str], timeout: float = 120.0):
        seen_cmds.append(cmd)
        assert "--repair" not in cmd
        assert "--proton-only" in cmd
        assert env["PROTON_DRIVE_CREDENTIALS_STORE"] == "pass"
        if "check_root_keys_escrowed.py" in cmd[1]:
            return _cp(
                cmd,
                0,
                "RKE004 OK: RKE OK proton drive copy matches repo sha256=deadbeef12345678\n",
            )
        if "check_signing_keys_recoverable.py" in cmd[1]:
            return _cp(cmd, 0, "OK: 1 signing key(s) checked, all recoverable\n")
        raise AssertionError(f"unexpected cmd: {cmd}")

    monkeypatch.setattr(tools, "_find_repo_tool", lambda rel: Path("/mock/repo") / rel)
    monkeypatch.setattr(tools, "_run_subprocess", _fake_run)
    out = json.loads(tools.proton_escrow_status(include_signing_keys=True))
    assert out["ok"] is True
    assert out["status"] == "OK"
    assert out["rke004"]["exit_code"] == 0
    assert out["sk004"]["exit_code"] == 0
    assert len(seen_cmds) == 2

    # Verify skip flag & DEAD exit-2 handling.
    def _fake_dead(cmd: list[str], *, env: dict[str, str], timeout: float = 120.0):
        return _cp(cmd, 2, "RKE004 DEAD: RKE DEAD proton drive: unauthenticated\n")

    monkeypatch.setattr(tools, "_run_subprocess", _fake_dead)
    out_dead = json.loads(tools.proton_escrow_status(include_signing_keys=False))
    assert out_dead["ok"] is False
    assert out_dead["status"] == "DEAD"
    assert out_dead["sk004"]["skipped"] is True


# ── proton_lumo_chat ───────────────────────────────────────────────────────────


def test_proton_lumo_chat_fails_soft_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    tools = _load_pack_module("proton_dev_tools_lumo_unset", "tools.py")
    monkeypatch.delenv("LUMO_API_KEY", raising=False)

    out = json.loads(tools.proton_lumo_chat("Hello Lumo"))
    assert out["ok"] is False
    assert out["configured"] is False
    assert "LUMO_API_KEY" in out["error"]
    assert "developer.proton.me" in out["guidance"]


def test_proton_lumo_chat_calls_endpoint_and_redacts_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tools = _load_pack_module("proton_dev_tools_lumo_ok", "tools.py")
    fake_key = "demo-lumo-bearer-key-7788"
    monkeypatch.setenv("LUMO_API_KEY", fake_key)
    monkeypatch.delenv("PROTON_LUMO_API_URL", raising=False)

    captured_req: dict[str, Any] = {}

    class _FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def read(self) -> bytes:
            return json.dumps({
                "id": "chatcmpl-lumo-1",
                "model": "lumo-max",
                "choices": [
                    {
                        "message": {"role": "assistant", "content": "Swiss zero-training answer."},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17},
            }).encode("utf-8")

    def _fake_urlopen(req, timeout=60.0):
        captured_req["url"] = req.full_url
        captured_req["auth"] = req.get_header("Authorization")
        captured_req["body"] = json.loads(req.data.decode("utf-8"))
        return _FakeResp()

    monkeypatch.setattr(tools.urllib.request, "urlopen", _fake_urlopen)
    out = json.loads(
        tools.proton_lumo_chat("Summarize SoD rules", model="lumo-max", system="Be brief.")
    )
    assert out["ok"] is True
    assert out["reply"] == "Swiss zero-training answer."
    assert out["privacy_tier"]["zero_training"] is True
    assert captured_req["url"] == "https://lumo-api.proton.me/v1/chat/completions"
    assert captured_req["auth"] == f"Bearer {fake_key}"
    assert captured_req["body"] == {
        "model": "lumo-max",
        "messages": [
            {"role": "system", "content": "Be brief."},
            {"role": "user", "content": "Summarize SoD rules"},
        ],
    }

    # Prove HTTP errors NEVER echo LUMO_API_KEY back to the model.
    def _fake_http_err(req, timeout=60.0):
        raise urllib.error.HTTPError(
            url=req.full_url,
            code=401,
            msg="Unauthorized",
            hdrs=None,
            fp=io.BytesIO(f"rejected bearer {fake_key}".encode()),
        )

    monkeypatch.setattr(tools.urllib.request, "urlopen", _fake_http_err)
    err_raw = tools.proton_lumo_chat("test")
    err_out = json.loads(err_raw)
    assert err_out["ok"] is False
    assert err_out["http_status"] == 401
    assert fake_key not in err_raw
    assert "[REDACTED]" in err_out["error"]
