"""Agent-callable tools for the ``awpatch`` ToolPack.

Exposes 5 fail-closed security patch operations so Aither, Atlas, Demi, Ignis,
and awdiscord can verify, inspect, apply, roll back, and package signed patches
as distributable ``.awpack`` bundles natively.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional


def _json_out(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True)


def _import_awpatch():
    """Import the installed `awpatch` brick even when `packs/` sits ahead on sys.path."""
    import importlib
    import sys

    pack_dir = Path(__file__).resolve().parent
    pack_parent = str(pack_dir.parent)

    def _is_brick(mod: Any) -> bool:
        return bool(mod is not None and hasattr(mod, "verify_patch_bundle") and hasattr(mod, "export_patch_awpack"))

    try:
        mod = importlib.import_module("awpatch")
        if _is_brick(mod):
            return mod, None
    except Exception:
        pass

    # If the toolpack folder `packs/awpatch` shadowed the brick on sys.path, temporarily
    # remove the pack parent directory and reload the real installed `awpatch` brick.
    saved_path = list(sys.path)
    saved_mods = {
        k: sys.modules.pop(k)
        for k in list(sys.modules)
        if k == "awpatch" or k.startswith("awpatch.")
    }
    try:
        sys.path[:] = [
            p for p in saved_path
            if Path(p or ".").resolve() not in (pack_dir, pack_dir.parent)
        ]
        mod = importlib.import_module("awpatch")
        if _is_brick(mod):
            return mod, None
    except Exception as exc:  # noqa: BLE001
        sys.modules.update(saved_mods)
        return None, (
            f"awpatch brick not installed ({type(exc).__name__}: {exc}). "
            "Install the `awpatch` package before running awpatch tools."
        )
    finally:
        sys.path[:] = saved_path

    sys.modules.update(saved_mods)
    return None, (
        "awpatch brick not found (shadowed by toolpack directory). "
        "Install the `awpatch` package before running awpatch tools."
    )


def awpatch_verify(
    source: str = "",
    expect_key: str = "",
    expect_bundle_key: str = "",
    require_bundle_sig: bool = False,
    require_red_patch_green: bool = True,
    base_url: str = "",
) -> str:
    """Cryptographically verify a signed security-patch bundle using awseal Ed25519
    and RED->PATCH->GREEN proof receipts. Fails closed on any 1-byte tamper,
    untrusted public key, missing seal, or unverified exploit proof.

    Pass `source` as an HTTP URL, local directory containing `awseal.json`, local
    JSON file, inline JSON bundle string, or `.awpack`/`.tar.gz` archive path.
    Leave `source` empty to fetch and verify the live `:8240` AitherThreatFeed
    signed patch bundle. Returns JSON, never raises.
    """
    mod, err = _import_awpatch()
    if mod is None:
        return _json_out({"ok": False, "error": err})
    try:
        res = mod.verify_patch_bundle(
            source.strip() or None,
            expect_key=expect_key.strip() or None,
            expect_bundle_key=expect_bundle_key.strip() or None,
            require_bundle_sig=bool(require_bundle_sig),
            require_red_patch_green=bool(require_red_patch_green),
            base_url=base_url.strip() or None,
        )
        return _json_out(res)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def awpatch_status(
    base_url: str = "",
    policy_dir: str = "",
    limit: int = 10,
) -> str:
    """Inspect live active deployed security patches, Ed25519 signer public key,
    enforcement mode (`audit` vs `enforce`), available rollback snapshots, and
    per-host convergence state from `:8240` AitherThreatFeed and the local policy
    store. Returns JSON, never raises.
    """
    mod, err = _import_awpatch()
    if mod is None:
        return _json_out({"ok": False, "error": err})
    try:
        res = mod.get_patch_status(
            base_url=base_url.strip() or None,
            policy_dir=policy_dir.strip() or None,
            limit=max(1, int(limit)),
        )
        return _json_out(res)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def awpatch_apply(
    mode: str = "audit",
    targets: str = "",
    bundle: str = "",
    expect_key: str = "",
    include_prod: bool = False,
    prod_approved: bool = False,
    approval_card_id: str = "",
    base_url: str = "",
    policy_dir: str = "",
    local_only: bool = False,
) -> str:
    """Verify Ed25519 and RED->PATCH->GREEN proofs first (fail-closed), enforce
    the `approval_required: true` guard on `prod` hosts (e.g. `prod-host`), and
    deploy verified patches via `:8240` `/agents/microsec-soc-sweep/deploy` or
    atomic local policy application with a rollback snapshot.

    `mode` must be `audit` (default) or `enforce`. `targets` is an optional
    comma-separated list such as `local,remote-gpu`. Mutating `prod` is refused
    unless `include_prod=True`, `prod_approved=True`, AND a non-empty human
    Decision Card `approval_card_id` are all explicitly supplied. Returns JSON,
    never raises.
    """
    mod, err = _import_awpatch()
    if mod is None:
        return _json_out({"ok": False, "error": err})
    try:
        target_list = [t.strip() for t in str(targets or "").split(",") if t.strip()] or None
        res = mod.apply_patch(
            mode=mode,
            targets=target_list,
            bundle=bundle.strip() or None,
            expect_key=expect_key.strip() or None,
            include_prod=bool(include_prod),
            prod_approved=bool(prod_approved),
            approval_card_id=approval_card_id.strip(),
            base_url=base_url.strip() or None,
            policy_dir=policy_dir.strip() or None,
            local_only=bool(local_only),
        )
        return _json_out(res)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def awpatch_rollback(
    snapshot_id: str = "",
    mode: str = "",
    expect_key: str = "",
    base_url: str = "",
    policy_dir: str = "",
    local_only: bool = False,
) -> str:
    """Re-verify the target snapshot's awseal Ed25519 seal fail-closed and restore
    the previous verified security-patch rule snapshot atomically with a receipt.

    Leave `snapshot_id` empty to restore the most recent snapshot. Leave
    `policy_dir` empty and `local_only=False` to roll back via `:8240`
    `/agents/microsec-soc-sweep/rollback`. Returns JSON, never raises.
    """
    mod, err = _import_awpatch()
    if mod is None:
        return _json_out({"ok": False, "error": err})
    try:
        res = mod.rollback_patch(
            snapshot_id=snapshot_id.strip() or None,
            mode=mode.strip() or None,
            expect_key=expect_key.strip() or None,
            base_url=base_url.strip() or None,
            policy_dir=policy_dir.strip() or None,
            local_only=bool(local_only),
        )
        return _json_out(res)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def awpatch_export_awpack(
    output_dir: str,
    source: str = "",
    pack_id: str = "awpatch.rules",
    version: str = "0.1.0",
    expect_key: str = "",
    signing_key_path: str = "",
    repo_index_path: str = "",
    repo_id: str = "aitherium-official",
    channel: str = "stable",
    base_url: str = "",
) -> str:
    """Package verified, awseal-signed security patches as a distributable
    `.awpack` bundle (reproducible `adk pack` PAX+gzip + `.sha256` + Ed25519
    `.sig` + embedded `patches/awseal.json`), and optionally publish it into an
    Ed25519-signed `awpack` `repo-index.json` so `awnix` endpoints and fleet
    agents can pull, install, upgrade, and roll back patches natively through
    `awpack`.

    Fails closed if the source patch bundle fails Ed25519 or RED->PATCH->GREEN
    verification or PKA001-PKA009 pack validation. Returns JSON, never raises.
    """
    mod, err = _import_awpatch()
    if mod is None:
        return _json_out({"ok": False, "error": err})
    if not str(output_dir or "").strip():
        return _json_out({"ok": False, "error": "output_dir is required"})
    try:
        res = mod.export_patch_awpack(
            source.strip() or None,
            output_dir=Path(output_dir).expanduser(),
            pack_id=pack_id.strip() or "awpatch.rules",
            version=version.strip() or "0.1.0",
            expect_key=expect_key.strip() or None,
            signing_key_path=signing_key_path.strip() or None,
            repo_index_path=repo_index_path.strip() or None,
            repo_id=repo_id.strip() or "aitherium-official",
            channel=channel.strip() or "stable",
            base_url=base_url.strip() or None,
        )
        return _json_out(res)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
