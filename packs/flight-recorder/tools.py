"""Agent-callable tools for the first-party ``flight-recorder`` ToolPack.

Wraps ``awblackbox`` (Zero-Video Perception Flight Recorder & Shadow-Replay
Self-Tuner) so ``awdk``, ``awsh``, and MCP agents can inspect live perception
KPIs, freeze zero-PII incident clips with canonical SHA-256 + Ed25519 flight
receipts, run deterministic zero-regression shadow-replay evaluations, diagnose
incidents or emit code-level ``pytest`` escalations, verify receipts
fail-closed, and roll back 180-second canary config snapshots atomically.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def _json_out(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False)


def _import_awblackbox() -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Import ``awblackbox`` submodules cleanly, falling back to in-repo source if needed."""
    def _load_mods() -> Dict[str, Any]:
        return {
            "ring": importlib.import_module("awblackbox.ring"),
            "receipts": importlib.import_module("awblackbox.receipts"),
            "replay": importlib.import_module("awblackbox.replay"),
            "canary": importlib.import_module("awblackbox.canary"),
        }

    try:
        return _load_mods(), None
    except Exception:
        pass

    # In-monorepo fallback when running directly from awpack/packs/flight-recorder
    pack_dir = Path(__file__).resolve().parent
    repo_root = pack_dir.parents[2] if len(pack_dir.parents) >= 3 else pack_dir.parent
    pkg_dir = repo_root / "AitherOS" / "packages" / "awblackbox"
    if pkg_dir.is_dir() and str(pkg_dir) not in sys.path:
        sys.path.insert(0, str(pkg_dir))
        try:
            return _load_mods(), None
        except Exception as exc:  # noqa: BLE001
            return None, (
                f"awblackbox package could not be imported ({type(exc).__name__}: {exc}). "
                "Install with: pip install awblackbox"
            )

    return None, (
        "awblackbox package is not installed. "
        "Install with: pip install awblackbox"
    )


def _load_json_value(raw: Any, field_name: str) -> Tuple[Any, Optional[str]]:
    """Parse an inline JSON string, a path to a JSON file, or an already-parsed object."""
    if raw is None:
        return None, None
    if isinstance(raw, (dict, list)):
        return raw, None
    text = str(raw).strip()
    if not text:
        return None, None

    if not text.startswith(("{", "[")):
        candidate = Path(text).expanduser()
        if candidate.is_file():
            try:
                return json.loads(candidate.read_text(encoding="utf-8")), None
            except Exception as exc:  # noqa: BLE001
                return None, f"failed to parse JSON file {candidate} for {field_name}: {exc}"

    try:
        return json.loads(text), None
    except ValueError as exc:
        return None, f"{field_name} must be valid JSON or a path to a JSON file ({exc})"


def _split_csv(raw: str) -> List[str]:
    return [part.strip() for part in str(raw or "").split(",") if part.strip()]


def bb_diagnostics(
    window_s: float = 15.0,
    library_dir: str = "",
    config_path: str = "",
    adapter: str = "",
) -> str:
    """Inspect live awblackbox perception KPIs, passive anomalies, recorded clip
    library inventory, recent canary config snapshot history, and Ed25519
    signing backend availability.

    Use this first when diagnosing jitter, stuck-standby, high unknown state
    rates, or undo-after-action spikes. Read-only; returns JSON, never raises.
    """
    mods, err = _import_awblackbox()
    if mods is None:
        return _json_out({"ok": False, "error": err})

    try:
        ring_mod = mods["ring"]
        receipts_mod = mods["receipts"]
        replay_mod = mods["replay"]
        canary_mod = mods["canary"]

        bb = ring_mod.get_default_blackbox()
        kpis = bb.health_kpis(window_s=max(1.0, float(window_s)))

        lib_root = Path(library_dir).expanduser() if str(library_dir or "").strip() else None
        lib = replay_mod.IncidentLibrary(lib_root)
        clips_meta = lib.list_clips(adapter=str(adapter or "").strip())

        cfg_path = Path(config_path).expanduser() if str(config_path or "").strip() else None
        store = canary_mod.ConfigStore(cfg_path)
        active_cfg = store.load()
        recent_history = store.list_history(limit=10)

        return _json_out(
            {
                "ok": True,
                "kpis": kpis,
                "anomalies": list(kpis.get("anomalies") or []),
                "library": {
                    "root": str(lib.root),
                    "clip_count": len(clips_meta),
                    "clips": clips_meta[:25],
                },
                "config_store": {
                    "config_path": str(store.config_path),
                    "history_path": str(store.history_path),
                    "active_keys": sorted(active_cfg.keys()),
                    "recent_snapshots": [
                        {
                            "id": h.get("id"),
                            "ts": h.get("ts"),
                            "kind": h.get("kind"),
                            "reason": h.get("reason"),
                            "changed_keys": sorted((h.get("changed") or {}).keys()),
                        }
                        for h in recent_history
                    ],
                },
                "signing_backends": receipts_mod.signing_backend_info(),
            }
        )
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def bb_capture_incident(
    kind: str = "false_positive",
    expected_label: str = "",
    window_s: float = 10.0,
    notes: str = "",
    frames_json: str = "",
    adapter: str = "generic",
    forbidden_actions: str = "",
    expected_actions: str = "",
    library_dir: str = "",
    sign_key_path: str = "",
    require_signed: bool = False,
    save: bool = True,
) -> str:
    """Freeze recent zero-video perception telemetry into a labeled IncidentClip
    and emit a canonical SHA-256 + Ed25519 flight receipt (awblackbox.receipt/1).

    Pass `frames_json` as an inline JSON array of frame records (or path to a
    JSON file) to capture from explicit telemetry frames, or leave empty to
    freeze the rolling in-memory BlackBoxRing. Raw video frames, images, PCM
    audio, and secret text fields are structurally hard-stripped before hashing
    or saving. Returns JSON, never raises.
    """
    mods, err = _import_awblackbox()
    if mods is None:
        return _json_out({"ok": False, "error": err})

    try:
        ring_mod = mods["ring"]
        receipts_mod = mods["receipts"]
        replay_mod = mods["replay"]

        adp_name = str(adapter or "generic").strip() or "generic"
        lib_root = Path(library_dir).expanduser() if str(library_dir or "").strip() else None
        key_p = Path(sign_key_path).expanduser() if str(sign_key_path or "").strip() else None
        forb_list = _split_csv(forbidden_actions) if str(forbidden_actions or "").strip() else None
        exp_list = _split_csv(expected_actions) if str(expected_actions or "").strip() else None

        parsed_frames, parse_err = _load_json_value(frames_json, "frames_json")
        if parse_err:
            return _json_out({"ok": False, "error": parse_err})

        if parsed_frames is not None:
            adp_obj = replay_mod.resolve_adapter(adp_name)
            ring = ring_mod.BlackBoxRing(adapter=adp_obj)
            frame_items: List[Any]
            if isinstance(parsed_frames, dict) and isinstance(parsed_frames.get("frames"), list):
                frame_items = list(parsed_frames["frames"])
            elif isinstance(parsed_frames, list):
                frame_items = list(parsed_frames)
            else:
                return _json_out(
                    {"ok": False, "error": "frames_json must be a JSON list of frames or a clip dict with 'frames'"}
                )
            for idx, item in enumerate(frame_items):
                if isinstance(item, dict):
                    t_mono = float(item.get("t_mono", item.get("t", idx * 0.033)))
                    ring.push(
                        ring_mod.FrameRecord(
                            t_mono=t_mono,
                            ts=float(item.get("ts", t_mono)),
                            state=str(item.get("state", item.get("pose", "idle"))),
                            signals=dict(item.get("signals") or {}),
                            actions=list(item.get("actions") or []),
                            events=list(item.get("events") or []),
                            pointer=item.get("pointer"),
                            metrics=dict(item.get("metrics") or {}),
                            flags=dict(item.get("flags") or {}),
                            meta=dict(item.get("meta") or {}),
                        )
                    )
        else:
            ring = ring_mod.get_default_blackbox().ring

        cap = ring.capture_incident(
            kind=str(kind or "false_positive"),
            expected_label=str(expected_label or ""),
            window_s=float(window_s),
            notes=str(notes or ""),
            expected_actions=exp_list,
            forbidden_actions=forb_list,
            save=False,
        )
        if not cap.get("ok"):
            return _json_out(cap)

        clip_dict = cap.get("clip") or {}
        clip_id = str(cap.get("clip_id") or clip_dict.get("id") or "")
        receipt_obj = receipts_mod.create_receipt(
            clip_dict,
            subject_kind="incident_clip",
            subject_id=clip_id,
            adapter=str(clip_dict.get("adapter") or adp_name),
            key_path=key_p,
            require_signed=bool(require_signed),
            sign=True,
        )
        receipt_dict = receipt_obj.to_dict()

        clip_path = ""
        receipt_path = ""
        if save:
            lib = replay_mod.IncidentLibrary(lib_root)
            clip_path_obj = lib.save_clip(clip_dict)
            target_rcpt = Path(clip_path_obj).with_suffix(".receipt.json")
            receipts_mod.write_receipt(receipt_obj, target_rcpt)
            clip_path = str(clip_path_obj)
            receipt_path = str(target_rcpt)

        return _json_out(
            {
                "ok": True,
                "clip_id": clip_id,
                "clip_path": clip_path,
                "receipt_path": receipt_path,
                "zero_media_verified": bool(receipt_dict.get("zero_media_verified", False)),
                "signed": bool(receipt_dict.get("signed", False)),
                "algorithm": receipt_dict.get("algorithm", ""),
                "content_sha256": receipt_dict.get("content_sha256", ""),
                "receipt": receipt_dict,
            }
        )
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def bb_shadow_replay(
    overrides: str,
    clips_dir: str = "",
    base_config: str = "",
    adapter: str = "",
    label: str = "",
    sanitize: bool = True,
    allow_tradeoff: bool = False,
    receipt_out: str = "",
    sign_key_path: str = "",
) -> str:
    """Deterministically shadow-replay candidate config `overrides` against
    recorded zero-video incident clips WITHOUT mutating live configuration.

    Enforces a hard zero-regression verdict (`safe_to_apply`): fails closed on
    any new forbidden action or regression on a previously passing clip, and
    strips immutable safety keys when `sanitize=True`. `overrides` and
    `base_config` accept inline JSON strings or paths to JSON files. Returns
    JSON, never raises.
    """
    mods, err = _import_awblackbox()
    if mods is None:
        return _json_out({"ok": False, "error": err})

    try:
        receipts_mod = mods["receipts"]
        replay_mod = mods["replay"]
        canary_mod = mods["canary"]

        ov_parsed, ov_err = _load_json_value(overrides, "overrides")
        if ov_err:
            return _json_out({"ok": False, "error": ov_err})
        if not isinstance(ov_parsed, dict):
            return _json_out({"ok": False, "error": "overrides must be a JSON object"})

        base_parsed, base_err = _load_json_value(base_config, "base_config")
        if base_err:
            return _json_out({"ok": False, "error": base_err})
        if base_parsed is None:
            base_cfg: Dict[str, Any] = canary_mod.ConfigStore().load()
        elif isinstance(base_parsed, dict):
            base_cfg = base_parsed
        else:
            return _json_out({"ok": False, "error": "base_config must be a JSON object"})

        lib_root = Path(clips_dir).expanduser() if str(clips_dir or "").strip() else None
        lib = replay_mod.IncidentLibrary(lib_root)
        adp_filter = str(adapter or "").strip()
        clips = lib.load_all(label=str(label or "").strip(), adapter=adp_filter)
        if not clips:
            return _json_out(
                {
                    "ok": False,
                    "safe_to_apply": False,
                    "total": 0,
                    "error": f"no incident clips found in {lib.root}",
                }
            )

        res = replay_mod.evaluate_patch(
            clips,
            base_cfg,
            ov_parsed,
            adapter=adp_filter or None,
            sanitize=bool(sanitize),
            allow_tradeoff=bool(allow_tradeoff),
        )

        rcpt_path_out = ""
        if str(receipt_out or "").strip():
            key_p = Path(sign_key_path).expanduser() if str(sign_key_path or "").strip() else None
            rcpt = receipts_mod.create_receipt(
                res,
                subject_kind="eval_report",
                subject_id=f"shadow_replay_{len(clips)}clips",
                adapter=adp_filter or clips[0].adapter,
                key_path=key_p,
                sign=True,
            )
            written = receipts_mod.write_receipt(rcpt, Path(receipt_out).expanduser())
            rcpt_path_out = str(written)
            res["scorecard_receipt_path"] = rcpt_path_out
            res["scorecard_sha256"] = rcpt.content_sha256
            res["scorecard_signed"] = rcpt.signed

        return _json_out(res)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "safe_to_apply": False, "error": f"{type(exc).__name__}: {exc}"})


def bb_diagnose_escalate(
    clips_dir: str = "",
    base_config: str = "",
    adapter: str = "",
    label: str = "",
    incident_id: str = "",
    run_autotune: bool = False,
    use_ai: bool = False,
    time_budget_s: float = 5.0,
) -> str:
    """Run structured root-cause diagnosis across captured incident clips,
    propose sanitized multi-parameter patches (optionally running time-bounded
    zero-regression `auto_tune` and sovereign AI patch proposals), or emit a
    ready-to-paste `code_level_escalation` `pytest` reproducer when no parameter
    patch can safely fix a clean incident. Returns JSON, never raises.
    """
    mods, err = _import_awblackbox()
    if mods is None:
        return _json_out({"ok": False, "error": err})

    try:
        replay_mod = mods["replay"]
        canary_mod = mods["canary"]

        base_parsed, base_err = _load_json_value(base_config, "base_config")
        if base_err:
            return _json_out({"ok": False, "error": base_err})
        if base_parsed is None:
            base_cfg: Dict[str, Any] = canary_mod.ConfigStore().load()
        elif isinstance(base_parsed, dict):
            base_cfg = base_parsed
        else:
            return _json_out({"ok": False, "error": "base_config must be a JSON object"})

        lib_root = Path(clips_dir).expanduser() if str(clips_dir or "").strip() else None
        lib = replay_mod.IncidentLibrary(lib_root)
        adp_filter = str(adapter or "").strip()
        clips = lib.load_all(label=str(label or "").strip(), adapter=adp_filter)
        inc_clip = lib.load_clip(incident_id.strip()) if str(incident_id or "").strip() else None
        if str(incident_id or "").strip() and inc_clip is None:
            return _json_out(
                {"ok": False, "error": f"incident clip {incident_id!r} not found in {lib.root}"}
            )
        if not clips and inc_clip is None:
            return _json_out({"ok": False, "error": f"no incident clips found in {lib.root}"})

        if run_autotune:
            out = replay_mod.auto_tune(
                clips,
                base_cfg,
                adapter=adp_filter or None,
                incident_clip=inc_clip,
                use_ai=bool(use_ai),
                time_budget_s=float(time_budget_s),
                zero_regression=True,
                library_dir=lib.root,
            )
        else:
            out = replay_mod.diagnose_clips(
                clips,
                base_cfg,
                adapter=adp_filter or None,
                incident_clip=inc_clip,
                use_ai=bool(use_ai),
                library_dir=lib.root,
            )
        return _json_out(out)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


def bb_verify_receipt(
    receipt: str,
    expect_key: str = "",
    require_signed: bool = False,
    payload_path: str = "",
) -> str:
    """Verify an awblackbox flight receipt (awblackbox.receipt/1) fail-closed:
    checks schema version, zero-media purity, canonical SHA-256 content digest,
    Ed25519 signature authenticity, and optional pinned signer public key.

    Pass `receipt` as a path to a `.receipt.json` file or an inline JSON string.
    Optionally pass `payload_path` to verify an external clip JSON file against
    the receipt digest. Returns JSON with independent verdicts (`content_ok`,
    `signature_ok`, `zero_media_ok`, `key_trusted`), never raises.
    """
    mods, err = _import_awblackbox()
    if mods is None:
        return _json_out({"ok": False, "error": err})

    try:
        receipts_mod = mods["receipts"]
        rcpt_parsed, rcpt_err = _load_json_value(receipt, "receipt")
        if rcpt_err:
            return _json_out({"ok": False, "errors": [rcpt_err]})
        if not isinstance(rcpt_parsed, dict):
            return _json_out({"ok": False, "errors": ["receipt must be a JSON object or path to a receipt file"]})

        ext_payload: Optional[Dict[str, Any]] = None
        if str(payload_path or "").strip():
            ext_parsed, ext_err = _load_json_value(payload_path, "payload_path")
            if ext_err or not isinstance(ext_parsed, dict):
                return _json_out({"ok": False, "errors": [ext_err or "payload_path must contain a JSON object"]})
            ext_payload = ext_parsed

        verdict = receipts_mod.verify_receipt(
            rcpt_parsed,
            expect_key=expect_key.strip() or None,
            require_signed=bool(require_signed),
            external_payload=ext_payload,
        )
        return _json_out(verdict)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "errors": [f"{type(exc).__name__}: {exc}"]})


def bb_canary_rollback(
    config_path: str = "",
    snapshot_id: str = "",
    reason: str = "toolpack_rollback",
    action: str = "rollback",
    history_limit: int = 10,
) -> str:
    """Inspect 180-second canary tune snapshot history or atomically roll back a
    configuration to its previous snapshot in `tune-history.jsonl`.

    Set `action="rollback"` (default) to revert to the latest apply snapshot (or
    a specific `snapshot_id`) and write a rollback audit entry. Set
    `action="status"` to inspect current config and recent snapshots without
    modifying disk. Returns JSON, never raises.
    """
    mods, err = _import_awblackbox()
    if mods is None:
        return _json_out({"ok": False, "error": err})

    try:
        canary_mod = mods["canary"]
        cfg_p = Path(config_path).expanduser() if str(config_path or "").strip() else None
        store = canary_mod.ConfigStore(cfg_p)
        act = str(action or "rollback").strip().lower()

        if act == "status":
            return _json_out(
                {
                    "ok": True,
                    "action": "status",
                    "config_path": str(store.config_path),
                    "history_path": str(store.history_path),
                    "config": store.load(),
                    "history": store.list_history(limit=max(1, int(history_limit))),
                }
            )
        if act != "rollback":
            return _json_out({"ok": False, "error": f"unsupported action {act!r} (expected 'rollback' or 'status')"})

        res = canary_mod.rollback_config(
            store,
            snapshot_id=snapshot_id.strip() or None,
            reason=str(reason or "toolpack_rollback"),
        )
        return _json_out(res)
    except Exception as exc:  # noqa: BLE001
        return _json_out({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
