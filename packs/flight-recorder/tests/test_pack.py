"""Validation, loader, registry, and end-to-end tool tests for the flight-recorder ToolPack."""

from __future__ import annotations

import json
import sys
from importlib import util
from pathlib import Path
from typing import Any, List

import pytest
import yaml

PACK_DIR = Path(__file__).resolve().parents[1]
PACKS_DIR = PACK_DIR.parent
AWPACK_ROOT = PACKS_DIR.parent
REPO_ROOT = AWPACK_ROOT.parent
AWBLACKBOX_DIR = REPO_ROOT / "AitherOS" / "packages" / "awblackbox"

for _p in (AWPACK_ROOT, REPO_ROOT / "awdk", AWBLACKBOX_DIR):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from adk import pack_author  # noqa: E402
from awblackbox.canary import ConfigStore, apply_patch_with_canary  # noqa: E402
from awblackbox.receipts import generate_ed25519_keypair  # noqa: E402

EXPECTED_TOOLS = (
    "bb_diagnostics",
    "bb_capture_incident",
    "bb_shadow_replay",
    "bb_diagnose_escalate",
    "bb_verify_receipt",
    "bb_canary_rollback",
)


def _load_pack():
    spec = util.spec_from_file_location("flight_recorder_pack_test", PACK_DIR / "__init__.py")
    assert spec and spec.loader
    mod = util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_pka_validate_dev_load_and_build(tmp_path: Path) -> None:
    rep_comm = pack_author.validate(PACK_DIR, community=True)
    assert rep_comm.ok, f"PKA (community) findings: {rep_comm.findings}"

    rep_fp = pack_author.validate(PACK_DIR, community=False)
    assert rep_fp.ok, f"PKA (first-party) findings: {rep_fp.findings}"

    dev = pack_author.dev_load(PACK_DIR)
    assert dev.ok, dev.error
    assert dev.registered == len(EXPECTED_TOOLS)
    assert set(dev.tool_names) == set(EXPECTED_TOOLS)

    built = pack_author.build(PACK_DIR, tmp_path / "dist")
    assert built.tarball.is_file()
    assert built.files >= 5


def test_pack_yaml_and_registry_discover_flight_recorder() -> None:
    from awpack.cli import PackRegistry

    pack_meta = yaml.safe_load((PACK_DIR / "pack.yaml").read_text(encoding="utf-8"))
    assert pack_meta["id"] == "flight-recorder"
    assert pack_meta["licence"] == "Apache-2.0"
    assert set(pack_meta["tools"]) == set(EXPECTED_TOOLS)

    reg = PackRegistry(PACKS_DIR)
    reg.discover()
    assert not reg.errors, reg.errors
    manifest = reg.get("flight-recorder")
    assert manifest is not None
    assert manifest["id"] == "flight-recorder"
    assert set(manifest["tools"]) == set(EXPECTED_TOOLS)


def test_register_registers_all_six_tools() -> None:
    mod = _load_pack()
    registered: List[str] = []

    class _Reg:
        def register(self, fn: Any) -> None:
            registered.append(fn.__name__)

    count = mod.register(_Reg())
    assert count == len(EXPECTED_TOOLS)
    assert sorted(registered) == sorted(EXPECTED_TOOLS)


def test_all_six_tools_end_to_end_with_fail_closed_gates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_pack()
    lib_dir = tmp_path / "clips"
    cfg_path = tmp_path / "config.json"
    key_path = tmp_path / "signer.key"
    kp = generate_ed25519_keypair(key_path)

    # 1) bb_capture_incident: strips raw pixels/audio/secrets & writes exact 2-file sidecar pair
    frames = [
        {
            "t": 0.0,
            "state": "idle",
            "signals": {
                "candidates": [{"action": "pointer.click", "score": 0.55}],
                "raw_frame": "data:image/png;base64,AAAA",
            },
            "actions": ["pointer.click"],
            "meta": {"password": "secret-password"},
        },
        {
            "t": 0.05,
            "state": "idle",
            "signals": {
                "candidates": [{"action": "pointer.click", "score": 0.52}],
            },
            "actions": ["pointer.click"],
        },
    ]
    # 1a) require_signed=True with no key MUST fail closed BEFORE writing any file to disk
    monkeypatch.delenv("AWBLACKBOX_KEY_PATH", raising=False)
    monkeypatch.delenv("AWSEAL_KEY_PATH", raising=False)
    empty_dir = tmp_path / "unsigned_fail_closed"
    unsigned_fail = json.loads(
        mod.bb_capture_incident(
            kind="false_positive",
            expected_label="idle_typing",
            frames_json=json.dumps(frames),
            adapter="generic",
            forbidden_actions="pointer.click",
            library_dir=str(empty_dir),
            require_signed=True,
            save=True,
        )
    )
    assert unsigned_fail["ok"] is False, unsigned_fail
    assert not empty_dir.exists() or list(empty_dir.iterdir()) == []

    # 1b) Signed capture writes exact 2-file pair (<clip>.json + <clip>.receipt.json)
    cap = json.loads(
        mod.bb_capture_incident(
            kind="false_positive",
            expected_label="idle_typing",
            notes="accidental click while resting",
            frames_json=json.dumps(frames),
            adapter="generic",
            forbidden_actions="pointer.click",
            library_dir=str(lib_dir),
            sign_key_path=str(key_path),
            require_signed=True,
            save=True,
        )
    )
    assert cap["ok"] is True, cap
    assert cap["signed"] is True
    assert cap["zero_media_verified"] is True
    clip_p = Path(cap["clip_path"])
    rcpt_p = Path(cap["receipt_path"])
    assert clip_p.is_file()
    assert rcpt_p.is_file()
    assert rcpt_p == clip_p.with_suffix(".receipt.json")
    assert sorted(p.name for p in lib_dir.iterdir()) == sorted([clip_p.name, rcpt_p.name])
    serialized_rcpt = json.dumps(cap["receipt"])
    assert "data:image/png" not in serialized_rcpt
    assert "secret-password" not in serialized_rcpt

    # 2) bb_verify_receipt: valid passes, 1-byte tamper & wrong key fail closed
    v_ok = json.loads(
        mod.bb_verify_receipt(
            receipt=cap["receipt_path"],
            expect_key=kp["public_key"],
            require_signed=True,
        )
    )
    assert v_ok["ok"] is True and v_ok["signature_ok"] is True and v_ok["key_trusted"] is True, v_ok

    tampered = json.loads(Path(cap["receipt_path"]).read_text(encoding="utf-8"))
    tampered["payload"]["notes"] = "TAMPERED"
    v_tamper = json.loads(
        mod.bb_verify_receipt(
            receipt=json.dumps(tampered),
            expect_key=kp["public_key"],
            require_signed=True,
        )
    )
    assert v_tamper["ok"] is False and v_tamper["content_ok"] is False, v_tamper

    v_wrong_key = json.loads(
        mod.bb_verify_receipt(
            receipt=cap["receipt_path"],
            expect_key="00" * 32,
            require_signed=True,
        )
    )
    assert v_wrong_key["ok"] is False and v_wrong_key["key_trusted"] is False, v_wrong_key

    # 3) bb_shadow_replay: passing fix vs failing regression + scorecard receipt
    base_cfg = {"trigger_threshold": 0.40}
    scorecard_rcpt = tmp_path / "scorecard.receipt.json"
    sr_pass = json.loads(
        mod.bb_shadow_replay(
            overrides=json.dumps({"trigger_threshold": 0.70}),
            clips_dir=str(lib_dir),
            base_config=json.dumps(base_cfg),
            adapter="generic",
            receipt_out=str(scorecard_rcpt),
            sign_key_path=str(key_path),
        )
    )
    assert sr_pass["ok"] is True, sr_pass
    assert sr_pass["safe_to_apply"] is True, sr_pass
    assert cap["clip_id"] in sr_pass["improved_clips"], sr_pass
    assert scorecard_rcpt.is_file()

    # Now start from passing baseline (0.70) and test a regressive candidate (0.30)
    sr_regress = json.loads(
        mod.bb_shadow_replay(
            overrides=json.dumps({"trigger_threshold": 0.30}),
            clips_dir=str(lib_dir),
            base_config=json.dumps({"trigger_threshold": 0.70}),
            adapter="generic",
        )
    )
    assert sr_regress["ok"] is True, sr_regress
    assert sr_regress["safe_to_apply"] is False, sr_regress
    assert sr_regress["new_forbidden"] and sr_regress["negative_regressions"], sr_regress

    # 4) bb_diagnose_escalate: unfixable passthrough incident triggers code_level_escalation pytest reproducer
    esc_lib = tmp_path / "esc_clips"
    esc_cap = json.loads(
        mod.bb_capture_incident(
            kind="false_positive",
            expected_label="stuck_close",
            notes="unfixable hard-coded close event",
            frames_json=json.dumps(
                [
                    {"t": 0.0, "state": "idle", "signals": {"sensor": 1.0}, "actions": ["window.close"]},
                    {"t": 0.05, "state": "idle", "signals": {"sensor": 1.0}, "actions": ["window.close"]},
                ]
            ),
            adapter="generic",
            forbidden_actions="window.close",
            library_dir=str(esc_lib),
            save=True,
        )
    )
    assert esc_cap["ok"] is True, esc_cap
    diag = json.loads(
        mod.bb_diagnose_escalate(
            clips_dir=str(esc_lib),
            base_config=json.dumps(base_cfg),
            adapter="generic",
            incident_id=esc_cap["clip_id"],
            run_autotune=False,
            use_ai=False,
        )
    )
    assert diag["ok"] is True, diag
    assert diag["summary"]["total"] == 1
    esc = diag["code_level_escalation"]
    assert esc is not None and esc["required"] is True, diag
    assert "def test_incident_" in esc["pytest_reproducer"]

    # 5) bb_canary_rollback + bb_diagnostics: apply -> status -> atomic rollback
    store = ConfigStore(cfg_path)
    store.save({"trigger_threshold": 0.40})
    applied = apply_patch_with_canary(
        store,
        {"trigger_threshold": 0.70},
        reason="unit_test_apply",
        source="test_pack",
    )
    assert applied["ok"] is True
    assert store.load()["trigger_threshold"] == 0.70

    st_before = json.loads(mod.bb_canary_rollback(config_path=str(cfg_path), action="status"))
    assert st_before["ok"] is True and st_before["config"]["trigger_threshold"] == 0.70

    rb = json.loads(
        mod.bb_canary_rollback(
            config_path=str(cfg_path),
            snapshot_id=applied["snapshot_id"],
            reason="unit_test_rollback",
        )
    )
    assert rb["ok"] is True, rb
    assert store.load()["trigger_threshold"] == 0.40

    dx = json.loads(
        mod.bb_diagnostics(
            window_s=15.0,
            library_dir=str(lib_dir),
            config_path=str(cfg_path),
            adapter="generic",
        )
    )
    assert dx["ok"] is True
    assert dx["library"]["clip_count"] == 1
    assert dx["signing_backends"]["ed25519_available"] is True
