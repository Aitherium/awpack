"""Integration and security tests for the canonical packs/awpatch ToolPack."""

from __future__ import annotations

import json
from importlib import util
from pathlib import Path

import pytest
from adk import pack_author

PACK_DIR = Path(__file__).resolve().parents[1]


def _load_tools():
    spec = util.spec_from_file_location("awpatch_pack_tools_test", PACK_DIR / "tools.py")
    mod = util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _build_signed_bundle(awseal_mod, tmp_path: Path, key_path: Path, bundle_id: str, rule_id: str):
    src = tmp_path / bundle_id
    src.mkdir(parents=True, exist_ok=True)
    patch = {
        "advisory_id": f"AITH-ADV-2026-{rule_id[-4:]}",
        "rule_id": rule_id,
        "verified": True,
        "status": "verified_red_patch_green",
        "checks": {
            "pre_patch_exploited": True,
            "post_patch_attacker_blocked": True,
            "post_patch_rotated_ip_blocked": True,
            "post_patch_benign_preserved": True,
        },
        "live_exploit_proof": {
            "yaml_valid": True,
            "before_patch_exploit": {"http": 200},
            "after_patch_exploit": {"http": 403, "response": {"leaked_bytes": 0}},
            "after_patch_rotated_ip_exploit": {"http": 403, "response": {"leaked_bytes": 0}},
            "after_patch_benign": {"http": 200},
        },
    }
    files_raw = {
        "active_rules.json": json.dumps([patch], indent=2, sort_keys=True) + "\n",
        "aither_firewall_microsec.yaml": f"rules:\n  - id: {rule_id}\n    action: drop_and_alert\n",
        "aither_guard_microsec.yaml": f"rules:\n  - id: {rule_id}\n    engine: AitherGuard\n",
        "manifest.json": json.dumps({"bundle_id": bundle_id}) + "\n",
    }
    for name, body in files_raw.items():
        (src / name).write_text(body, encoding="utf-8", newline="\n")
    seal = awseal_mod.sign(src, key_path=key_path, subject=f"microsec:{bundle_id}")
    awseal_mod.write(seal, src)
    bundle = {
        "ok": True,
        "bundle_id": bundle_id,
        "signer_public_key_hex": seal.public_key,
        "awseal": seal.to_dict(),
        "files_raw": files_raw,
        "patches": [patch],
    }
    return bundle, seal.public_key


def test_pka_validate_dev_load_and_build(tmp_path: Path) -> None:
    rep = pack_author.validate(PACK_DIR, community=True)
    assert rep.ok, f"PKA findings: {rep.findings}"
    dev = pack_author.dev_load(PACK_DIR)
    assert dev.ok, dev.error
    assert set(dev.tool_names) == {
        "awpatch_verify",
        "awpatch_status",
        "awpatch_apply",
        "awpatch_rollback",
        "awpatch_export_awpack",
    }
    built = pack_author.build(PACK_DIR, tmp_path / "dist")
    assert built.tarball.is_file()
    assert built.files >= 5


def test_tools_verify_tamper_apply_prod_guard_rollback_and_awpack_roundtrip(tmp_path: Path) -> None:
    awseal_keys = pytest.importorskip("awseal.keys")
    awseal_mod = pytest.importorskip("awseal.seal")
    tools = _load_tools()
    key = awseal_keys.generate(tmp_path / "pack.key")
    b1, pub = _build_signed_bundle(awseal_mod, tmp_path, key, "pack-b1", "RULE-0001")
    b2, _ = _build_signed_bundle(awseal_mod, tmp_path, key, "pack-b2", "RULE-0002")

    # Verify valid bundle
    v1 = json.loads(tools.awpatch_verify(source=json.dumps(b1), expect_key=pub))
    assert v1["ok"] is True, v1

    # 1-byte tamper MUST fail closed
    tampered = json.loads(json.dumps(b1))
    tampered["files_raw"]["manifest.json"] = tampered["files_raw"]["manifest.json"].replace("pack-b1", "pack-bX")
    v_bad = json.loads(tools.awpatch_verify(source=json.dumps(tampered), expect_key=pub))
    assert v_bad["ok"] is False
    assert v_bad["content_ok"] is False

    # Prod approval guard MUST refuse unapproved prod
    pdir = tmp_path / "policy"
    blocked = json.loads(
        tools.awpatch_apply(
            mode="enforce",
            targets="local,prod-host",
            bundle=json.dumps(b1),
            expect_key=pub,
            policy_dir=str(pdir),
            local_only=True,
        )
    )
    assert blocked["ok"] is False
    assert blocked["status"] == "awaiting_prod_approval"

    # Local apply v1 -> apply v2 -> status -> rollback -> v1 restored
    a1 = json.loads(
        tools.awpatch_apply(
            mode="audit",
            targets="local",
            bundle=json.dumps(b1),
            expect_key=pub,
            policy_dir=str(pdir),
            local_only=True,
        )
    )
    assert a1["ok"] is True, a1
    a2 = json.loads(
        tools.awpatch_apply(
            mode="enforce",
            targets="local",
            bundle=json.dumps(b2),
            expect_key=pub,
            policy_dir=str(pdir),
            local_only=True,
        )
    )
    assert a2["ok"] is True, a2
    assert a2["snapshot_id"]

    st = json.loads(tools.awpatch_status(base_url="http://127.0.0.1:1", policy_dir=str(pdir)))
    assert st["local_policy"]["awseal_verified"] is True
    assert st["local_policy"]["mode"] == "enforce"

    rb = json.loads(tools.awpatch_rollback(policy_dir=str(pdir), expect_key=pub, local_only=True))
    assert rb["ok"] is True, rb
    assert rb["bundle_id"] == "pack-b1"
    assert "RULE-0001" in (pdir / "active_rules.json").read_text(encoding="utf-8")

    # Export .awpack + signed awpack repo-index.json + verify round-trip
    out_dir = tmp_path / "awpack-out"
    repo_idx = tmp_path / "awpack-repo" / "repo-index.json"
    exp = json.loads(
        tools.awpatch_export_awpack(
            output_dir=str(out_dir),
            source=json.dumps(b1),
            pack_id="awpatch.rules",
            version="0.1.0",
            expect_key=pub,
            signing_key_path=str(key),
            repo_index_path=str(repo_idx),
        )
    )
    assert exp["ok"] is True, exp
    v_awp = json.loads(
        tools.awpatch_verify(
            source=exp["awpack_path"],
            expect_key=pub,
            expect_bundle_key=exp["bundle_public_key_hex"],
            require_bundle_sig=True,
        )
    )
    assert v_awp["ok"] is True, v_awp
