"""Hydra Autonomous Ops Autopilot stdlib-only agent tools.

Zero external dependencies (Python standard library only). Wire-compatible with:
- AitherOS/lib/orchestration/hydra_ops_orchestrator.py
- cloudflare/openaw-app/src/workspace-hydra-ops.js

Security invariants:
- Fail-closed Decision Card gates (approved=True + valid d-xxxx decision_card_id)
  for all mutating operations and T1/T2 playbooks.
- Hard T2 safety floors on terminate_kill_switch and cve_to_patch (never lowered,
  never auto-promoted).
- High world_model_surprise >= 0.7 auto-escalates T0/T1 to T2.
- Constant-time HMAC-SHA256 verification with finite timestamp replay guard and
  NO untimestamped plain-HMAC fallthrough when a timestamp is present.
- 0600 local state and SHA-256 tamper-evident receipt storage (0700 parent dir).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

HYDRA_HEADS: tuple[str, ...] = (
    "salescompel",
    "signxline",
    "serenehr",
    "servidora",
    "sophidora",
    "gidora",
    "whisperwell",
    "greetwell",
    "zeroauthy",
    "microsec",
)
HYDRA_HEAD_SET: frozenset[str] = frozenset(HYDRA_HEADS)

PLAYBOOKS: tuple[str, ...] = (
    "hire_to_onboard",
    "terminate_kill_switch",
    "deal_to_delivery",
    "ticket_to_kb",
    "cve_to_patch",
)
PLAYBOOK_SET: frozenset[str] = frozenset(PLAYBOOKS)

HARD_T2_PLAYBOOKS: frozenset[str] = frozenset({
    "terminate_kill_switch",
    "cve_to_patch",
})

DEFAULT_TIERS: dict[str, str] = {
    "hire_to_onboard": "T1",
    "terminate_kill_switch": "T2",
    "deal_to_delivery": "T1",
    "ticket_to_kb": "T1",
    "cve_to_patch": "T2",
}

TIER_RANK: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2}

EVENT_TO_PLAYBOOK: dict[tuple[str, str], str] = {
    ("signxline", "offer.signed"): "hire_to_onboard",
    ("serenehr", "employee.terminated"): "terminate_kill_switch",
    ("salescompel", "deal.closed_won"): "deal_to_delivery",
    ("servidora", "incident.resolved"): "ticket_to_kb",
    ("microsec", "cve.alert"): "cve_to_patch",
}

SURPRISE_ESCALATION_THRESHOLD: float = 0.7
EARNED_AUTONOMY_MIN_RUNS: int = 30
EARNED_AUTONOMY_MIN_RATE: float = 0.95
DEFAULT_SKEW_S: float = 300.0
GENESIS_HASH: str = "0" * 64

_CARD_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
_CARD_ID_RE = re.compile(r"^d-[23456789abcdefghjkmnpqrstuvwxyz]{4,12}$")
_SIG_RE = re.compile(r"^sha256=([0-9a-f]{64})$")
_WS_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _new_card_id() -> str:
    return "d-" + "".join(secrets.choice(_CARD_ALPHABET) for _ in range(10))


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _valid_ws(workspace_id: str) -> str | None:
    ws = str(workspace_id or "").strip()
    if not ws or not _WS_RE.match(ws):
        return None
    return ws


def _resolve_state_path(state_path: str = "") -> Path:
    path = (
        Path(state_path).expanduser()
        if (state_path or "").strip()
        else Path.home() / ".aither" / "hydra_autopilot" / "state.json"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _empty_state() -> dict[str, Any]:
    return {
        "policies": {},
        "events": {},
        "decisions": {},
        "receipts": {},
        "receipt_heads": {},
        "autonomy": {},
    }


def _read_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return _empty_state()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            base = _empty_state()
            for k in base:
                if isinstance(data.get(k), dict):
                    base[k] = data[k]
            return base
    except (OSError, ValueError) as exc:
        logger.debug("Could not read hydra autopilot state %s: %s", path, exc)
    return _empty_state()


def _write_state_0600(path: Path, data: dict[str, Any]) -> None:
    raw = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped for %s: %s", path, exc)


_RECEIPT_IMMUTABLE_KEYS: tuple[str, ...] = (
    "schema",
    "record_type",
    "receipt_id",
    "workspace_id",
    "playbook",
    "event_id",
    "idempotency_key",
    "trust_tier",
    "decision_card_id",
    "approved_by",
    "target_receipt_id",
    "target_receipt_hash",
    "steps",
    "rollback_plan",
    "rollback_results",
    "rollback_reason",
    "rollback_decision_card_id",
    "prev_hash",
    "created_at",
)


def _compute_receipt_hash(receipt: dict[str, Any]) -> str:
    body = {k: receipt[k] for k in _RECEIPT_IMMUTABLE_KEYS if k in receipt}
    return _sha256_hex(_canonical(body))


def _verify_receipt_hash(receipt: dict[str, Any]) -> bool:
    stored = str(receipt.get("receipt_hash") or "")
    if len(stored) != 64:
        return False
    return hmac.compare_digest(stored, _compute_receipt_hash(receipt))


def _verify_hmac(
    raw_body: str,
    signature: str,
    secret: str,
    *,
    timestamp: str | None = None,
    now_ts: float | None = None,
    max_skew_s: float = DEFAULT_SKEW_S,
) -> bool:
    sec = str(secret or "")
    sig = str(signature or "").strip().lower()
    if not sec or not _SIG_RE.match(sig):
        return False
    if timestamp is not None:
        ts_str = str(timestamp).strip()
        if not ts_str or len(ts_str) > 32:
            return False
        try:
            ts_val = float(ts_str)
        except ValueError:
            return False
        now_val = float(time.time() if now_ts is None else now_ts)
        if not (math.isfinite(ts_val) and math.isfinite(now_val)) or ts_val <= 0:
            return False
        if abs(now_val - ts_val) > max_skew_s:
            return False
        msg = f"{ts_str}.{raw_body}".encode("utf-8")
        expected = "sha256=" + hmac.new(sec.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        # Strict: NO untimestamped plain-HMAC fallthrough when timestamp is present!
        return hmac.compare_digest(sig, expected)
    digest = hmac.new(sec.encode("utf-8"), raw_body.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, f"sha256={digest}")


def _policy_matrix(state: dict[str, Any], ws: str) -> dict[str, dict[str, Any]]:
    ws_pol = state["policies"].get(ws, {})
    out: dict[str, dict[str, Any]] = {}
    for pb in PLAYBOOKS:
        floor = "T2" if pb in HARD_T2_PLAYBOOKS else "T0"
        tier = str(ws_pol.get(pb) or DEFAULT_TIERS[pb]).upper()
        if TIER_RANK.get(tier, 2) < TIER_RANK[floor]:
            tier = floor
        out[pb] = {
            "playbook": pb,
            "tier": tier,
            "safety_floor": floor,
            "hard_t2_locked": pb in HARD_T2_PLAYBOOKS,
        }
    return out


def _effective_tier(
    state: dict[str, Any],
    ws: str,
    playbook: str,
    surprise: float,
) -> tuple[str, str]:
    pol = _policy_matrix(state, ws)[playbook]
    tier = pol["tier"]
    reason = ""
    if surprise >= SURPRISE_ESCALATION_THRESHOLD and tier != "T2":
        tier = "T2"
        reason = f"world_model_surprise>={SURPRISE_ESCALATION_THRESHOLD}"
    return tier, reason


def _plan_steps(playbook: str, payload: dict[str, Any], ws: str, idem: str) -> list[dict[str, Any]]:
    specs: dict[str, list[tuple[str, str, str, str, bool]]] = {
        "hire_to_onboard": [
            ("serenehr", "create_employee", "/api/v1/employees", "archive_employee", True),
            ("zeroauthy", "provision_sso", "/api/v1/users", "disable_sso", True),
            ("servidora", "w1_laptop_access", "/api/v1/workflows/w1-onboard", "cancel_w1", True),
            ("whisperwell", "join_channels", "/api/v1/channels/members", "leave_channels", True),
            ("sophidora", "create_handbook", "/api/v1/pages", "archive_handbook", True),
            ("signxline", "attach_receipt", "/api/v1/envelopes/meta", "clear_meta", True),
        ],
        "terminate_kill_switch": [
            ("zeroauthy", "revoke_sso", "/api/v1/users/revoke-all", "manual_restore", False),
            ("whisperwell", "revoke_chat", "/api/v1/users/deactivate", "reactivate_chat", True),
            ("servidora", "revoke_itsm", "/api/v1/users/revoke", "restore_itsm", True),
            ("gidora", "revoke_tracker", "/api/v1/users/revoke", "restore_tracker", True),
            ("salescompel", "revoke_crm", "/api/v1/users/revoke", "restore_crm", True),
            ("servidora", "open_asset_return", "/api/v1/tickets", "cancel_ticket", True),
            ("microsec", "audit_seal", "/api/v1/audit/seal", "append_amendment", False),
        ],
        "deal_to_delivery": [
            ("greetwell", "create_openaw_space", "/api/projects", "archive_space", True),
            ("servidora", "create_onboarding", "/api/v1/tickets/onboarding", "close_queue", True),
            ("gidora", "create_delivery_proj", "/api/v1/projects", "archive_project", True),
            ("sophidora", "create_client_space", "/api/v1/spaces", "archive_space", True),
            ("whisperwell", "create_delivery_room", "/api/v1/rooms", "archive_room", True),
        ],
        "ticket_to_kb": [
            ("servidora", "extract_resolution", "/api/v1/incidents/resolution", "noop", True),
            ("sophidora", "draft_sovereign_kb", "/api/v1/articles/draft", "delete_draft", True),
            ("sophidora", "publish_kb", "/api/v1/articles/publish", "unpublish_kb", True),
        ],
        "cve_to_patch": [
            ("servidora", "open_p1_incident", "/api/v1/incidents", "close_incident", True),
            ("microsec", "attach_awseal", "/api/v1/awseal/attach", "append_supersede", False),
            ("gidora", "create_cve_bug", "/api/v1/issues", "close_bug", True),
            ("whisperwell", "alert_secops", "/api/v1/messages", "post_rollback_msg", True),
            ("microsec", "apply_awpatch", "/api/v1/awpatch/apply", "rollback_awpatch", True),
        ],
    }
    steps: list[dict[str, Any]] = []
    for idx, (head, action, endpoint, rb_action, reversible) in enumerate(specs[playbook], 1):
        step_id = f"s{idx:02d}_{head}_{action}"
        extra = (
            {"ai_provider": "sovereign_local_zero_cost", "cost_usd": 0.0}
            if action == "draft_sovereign_kb"
            else {}
        )
        steps.append({
            "step_id": step_id,
            "order": idx,
            "head": head,
            "action": action,
            "endpoint": endpoint,
            "idempotency_key": f"{ws}:{playbook}:{idem}:{step_id}",
            "params": {**payload, **extra},
            "status": "executed",
            "rollback": {
                "step_id": step_id,
                "head": head,
                "rollback_action": rb_action,
                "reversible": reversible,
            },
        })
    return steps


def _seal_receipt(
    state: dict[str, Any],
    *,
    ws: str,
    playbook: str,
    event_id: str,
    idem: str,
    trust_tier: str,
    steps: list[dict[str, Any]],
    decision_card_id: str | None,
    approved_by: str,
) -> dict[str, Any]:
    receipt_id = f"rcpt_{secrets.token_hex(8)}"
    prev_hash = str(state["receipt_heads"].get(ws) or GENESIS_HASH)
    receipt: dict[str, Any] = {
        "schema": "aither.anb.receipt/v1",
        "record_type": "execution",
        "receipt_id": receipt_id,
        "workspace_id": ws,
        "playbook": playbook,
        "event_id": event_id,
        "idempotency_key": idem,
        "trust_tier": trust_tier,
        "status": "executed",
        "decision_card_id": decision_card_id,
        "approved_by": approved_by,
        "steps": steps,
        "rollback_plan": [dict(s["rollback"]) for s in reversed(steps)],
        "prev_hash": prev_hash,
        "created_at": _now_iso(),
        "rolled_back_at": None,
        "rollback_receipt_id": None,
    }
    receipt["receipt_hash"] = _compute_receipt_hash(receipt)
    state["receipts"][receipt_id] = receipt
    state["receipt_heads"][ws] = receipt["receipt_hash"]
    return receipt


def _autonomy_snapshot(state: dict[str, Any], ws: str, playbook: str) -> dict[str, Any]:
    key = f"{ws}:{playbook}"
    bucket = state["autonomy"].get(
        key,
        {"total_decisions": 0, "untouched_approvals": 0, "edited_approvals": 0, "rejections": 0},
    )
    total = int(bucket.get("total_decisions", 0))
    untouched = int(bucket.get("untouched_approvals", 0))
    rate = (untouched / total) if total > 0 else 0.0
    pol = _policy_matrix(state, ws)[playbook]
    hard_locked = playbook in HARD_T2_PLAYBOOKS
    eligible = False
    suggested_tier: str | None = None
    blocked_reason = ""
    if hard_locked:
        blocked_reason = "hard_t2_safety_floor"
    elif pol["tier"] == "T0":
        blocked_reason = "already_t0"
    elif total >= EARNED_AUTONOMY_MIN_RUNS and rate >= EARNED_AUTONOMY_MIN_RATE:
        eligible = True
        suggested_tier = "T0" if pol["tier"] == "T1" else "T1"

    return {
        "workspace_id": ws,
        "playbook": playbook,
        "current_tier": pol["tier"],
        "safety_floor": pol["safety_floor"],
        "hard_t2_locked": hard_locked,
        "total_decisions": total,
        "untouched_approvals": untouched,
        "edited_approvals": int(bucket.get("edited_approvals", 0)),
        "rejections": int(bucket.get("rejections", 0)),
        "untouched_rate": round(rate, 4),
        "promotion_eligible": eligible,
        "suggested_tier": suggested_tier,
        "blocked_reason": blocked_reason,
    }


def _record_autonomy(
    state: dict[str, Any], ws: str, playbook: str, *, approved: bool, edited: bool
) -> dict[str, Any]:
    key = f"{ws}:{playbook}"
    bucket = state["autonomy"].setdefault(
        key,
        {"total_decisions": 0, "untouched_approvals": 0, "edited_approvals": 0, "rejections": 0},
    )
    bucket["total_decisions"] = int(bucket.get("total_decisions", 0)) + 1
    if approved and not edited:
        bucket["untouched_approvals"] = int(bucket.get("untouched_approvals", 0)) + 1
    elif approved and edited:
        bucket["edited_approvals"] = int(bucket.get("edited_approvals", 0)) + 1
    else:
        bucket["rejections"] = int(bucket.get("rejections", 0)) + 1
    return _autonomy_snapshot(state, ws, playbook)


# ── Exported Tools (6 stdlib-only tools) ──────────────────────────────────────


def hydra_morning_brief(
    workspace_id: str = "default",
    state_path: str = "",
) -> dict[str, Any]:
    """Return the single 60-second Morning Brief digest for a Hydra workspace.

    Aggregates pending T1 batch items, urgent T2 Decision Cards, overnight T0
    autonomous receipts, and Earned Autonomy promotion prompts.
    """
    ws = _valid_ws(workspace_id)
    if not ws:
        return {"ok": False, "error": "Invalid workspace_id"}
    path = _resolve_state_path(state_path)
    state = _read_state(path)
    t1_batch = [
        d
        for d in state["decisions"].values()
        if d.get("workspace_id") == ws
        and d.get("status") == "open"
        and d.get("trust_tier") == "T1"
        and d.get("batch_approvable") is True
    ]
    t2_urgent = [
        d
        for d in state["decisions"].values()
        if d.get("workspace_id") == ws
        and d.get("status") == "open"
        and (d.get("trust_tier") == "T2" or not d.get("batch_approvable"))
    ]
    t0_receipts = [
        r
        for r in state["receipts"].values()
        if r.get("workspace_id") == ws
        and r.get("trust_tier") == "T0"
        and r.get("record_type", "execution") == "execution"
    ]
    promotions = [
        s
        for pb in PLAYBOOKS
        if (s := _autonomy_snapshot(state, ws, pb))["promotion_eligible"]
    ]
    return {
        "ok": True,
        "workspace_id": ws,
        "generated_at": _now_iso(),
        "pending_t1_batch": t1_batch,
        "urgent_t2_cards": t2_urgent,
        "overnight_t0_receipts": t0_receipts,
        "earned_autonomy_prompts": promotions,
        "summary": {
            "t1_pending": len(t1_batch),
            "t2_urgent": len(t2_urgent),
            "t0_overnight": len(t0_receipts),
            "promotion_prompts": len(promotions),
        },
    }


def hydra_dispatch_event(
    head: str,
    event_type: str,
    payload_json: str = "{}",
    workspace_id: str = "default",
    idempotency_key: str = "",
    signature: str = "",
    timestamp: str = "",
    webhook_secret: str = "",
    world_model_surprise: float = 0.0,
    state_path: str = "",
) -> dict[str, Any]:
    """Verify, deduplicate, and route a 10-head Hydra event through T0/T1/T2 trust tiers.

    When webhook_secret or signature is supplied, verifies constant-time HMAC-SHA256
    with finite timestamp replay protection (no untimestamped fallthrough when timestamp
    is provided). Queues fail-closed Decision Cards for T1/T2 playbooks.
    """
    ws = _valid_ws(workspace_id)
    if not ws:
        return {"ok": False, "error": "Invalid workspace_id"}
    h = str(head or "").strip().lower()
    if h not in HYDRA_HEAD_SET:
        return {"ok": False, "error": f"Unknown head {h!r}; expected one of {HYDRA_HEADS}"}
    ev_type = str(event_type or "").strip().lower()
    if not ev_type:
        return {"ok": False, "error": "event_type is required"}
    if isinstance(world_model_surprise, bool) or not math.isfinite(float(world_model_surprise)):
        return {"ok": False, "error": "world_model_surprise must be finite"}
    surprise = float(world_model_surprise)
    if surprise < 0.0 or surprise > 1.0:
        return {"ok": False, "error": "world_model_surprise must be in [0.0, 1.0]"}

    raw_body = str(payload_json or "{}")
    secret = (webhook_secret or "").strip() or os.environ.get("HYDRA_WEBHOOK_SECRET", "").strip()
    if signature or secret:
        ts_arg: str | None = timestamp if timestamp != "" else None
        if not _verify_hmac(raw_body, signature, secret, timestamp=ts_arg):
            return {
                "ok": False,
                "error": "HMAC-SHA256 webhook signature or timestamp verification failed",
            }

    try:
        payload = json.loads(raw_body)
    except ValueError:
        return {"ok": False, "error": "payload_json must be valid JSON"}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "payload_json must decode to a JSON object"}

    path = _resolve_state_path(state_path)
    state = _read_state(path)

    event_id = str(payload.get("event_id") or f"evt_{secrets.token_hex(8)}")[:96]
    default_idem = f"idem_{_sha256_hex(f'{ws}:{h}:{ev_type}:{event_id}')[:24]}"
    idem = (idempotency_key or "").strip() or default_idem
    dedup_key = f"{ws}:{idem}"
    if dedup_key in state["events"]:
        prior = state["events"][dedup_key]
        return {"ok": True, "duplicate": True, **prior}

    playbook = EVENT_TO_PLAYBOOK.get((h, ev_type))
    if not playbook:
        rec = {
            "event_id": event_id,
            "idempotency_key": idem,
            "workspace_id": ws,
            "head": h,
            "event_type": ev_type,
            "playbook": None,
            "trust_tier": "T0",
            "status": "ignored_no_playbook",
        }
        state["events"][dedup_key] = rec
        _write_state_0600(path, state)
        return {"ok": True, "duplicate": False, **rec}

    tier, esc_reason = _effective_tier(state, ws, playbook, surprise)
    steps = _plan_steps(playbook, payload, ws, idem)
    if tier == "T0":
        receipt = _seal_receipt(
            state,
            ws=ws,
            playbook=playbook,
            event_id=event_id,
            idem=idem,
            trust_tier="T0",
            steps=steps,
            decision_card_id=None,
            approved_by="autopilot_t0",
        )
        rec = {
            "event_id": event_id,
            "idempotency_key": idem,
            "workspace_id": ws,
            "head": h,
            "event_type": ev_type,
            "playbook": playbook,
            "trust_tier": "T0",
            "status": "executed",
            "receipt_id": receipt["receipt_id"],
        }
        state["events"][dedup_key] = rec
        _write_state_0600(path, state)
        return {"ok": True, "duplicate": False, **rec, "receipt": receipt}

    card_id = _new_card_id()
    decision = {
        "decision_card_id": card_id,
        "workspace_id": ws,
        "event_id": event_id,
        "idempotency_key": idem,
        "head": h,
        "event_type": ev_type,
        "playbook": playbook,
        "trust_tier": tier,
        "batch_approvable": tier == "T1",
        "escalation_reason": esc_reason,
        "status": "open",
        "payload": payload,
        "steps_planned": len(steps),
        "created_at": _now_iso(),
    }
    state["decisions"][card_id] = decision
    rec = {
        "event_id": event_id,
        "idempotency_key": idem,
        "workspace_id": ws,
        "head": h,
        "event_type": ev_type,
        "playbook": playbook,
        "trust_tier": tier,
        "batch_approvable": tier == "T1",
        "escalation_reason": esc_reason,
        "status": "pending_approval",
        "requires_decision_card": True,
        "decision_card_id": card_id,
    }
    state["events"][dedup_key] = rec
    _write_state_0600(path, state)
    return {"ok": True, "duplicate": False, **rec}


def hydra_trust_policy(
    workspace_id: str = "default",
    action: str = "get",
    playbook: str = "",
    tier: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    state_path: str = "",
) -> dict[str, Any]:
    """Read or update per-workspace playbook trust tiers while enforcing hard T2 floors.

    action="set" fails closed behind an explicit Decision Card gate and refuses to
    lower terminate_kill_switch or cve_to_patch below T2.
    """
    ws = _valid_ws(workspace_id)
    if not ws:
        return {"ok": False, "error": "Invalid workspace_id"}
    path = _resolve_state_path(state_path)
    state = _read_state(path)
    act = str(action or "get").strip().lower()
    if act == "get":
        return {"ok": True, "workspace_id": ws, "policies": _policy_matrix(state, ws)}
    if act != "set":
        return {"ok": False, "error": "action must be 'get' or 'set'"}

    pb = str(playbook or "").strip()
    t = str(tier or "").strip().upper()
    if pb not in PLAYBOOK_SET:
        return {"ok": False, "error": f"Unknown playbook {pb!r}"}
    if t not in TIER_RANK:
        return {"ok": False, "error": "tier must be T0, T1, or T2"}
    if pb in HARD_T2_PLAYBOOKS and t != "T2":
        return {
            "ok": False,
            "error": f"Hard T2 safety floor: {pb!r} cannot be lowered to {t}",
        }

    cid = str(decision_card_id or "").strip().lower()
    if not (approved and _CARD_ID_RE.match(cid)):
        pending_id = _new_card_id()
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "mutated": False,
            "card_id": pending_id,
            "proposed": {"workspace_id": ws, "playbook": pb, "tier": t},
        }

    state["policies"].setdefault(ws, {})[pb] = t
    _write_state_0600(path, state)
    return {
        "ok": True,
        "status": "updated",
        "mutated": True,
        "workspace_id": ws,
        "decision_card_id": cid,
        "policy": _policy_matrix(state, ws)[pb],
    }


def hydra_execute_playbook(
    playbook: str,
    payload_json: str = "{}",
    workspace_id: str = "default",
    idempotency_key: str = "",
    world_model_surprise: float = 0.0,
    approved: bool = False,
    decision_card_id: str = "",
    approved_by: str = "operator",
    edited: bool = False,
    state_path: str = "",
) -> dict[str, Any]:
    """Plan and execute one of the 5 cross-app Hydra playbooks with a SHA-256 receipt.

    Fails closed behind a Decision Card for T1/T2 tiers (and when surprise >= 0.7).
    Records human approvals in the Earned Autonomy tracker and stores 0600 receipts.
    """
    ws = _valid_ws(workspace_id)
    if not ws:
        return {"ok": False, "error": "Invalid workspace_id"}
    pb = str(playbook or "").strip()
    if pb not in PLAYBOOK_SET:
        return {"ok": False, "error": f"Unknown playbook {pb!r}"}
    if isinstance(world_model_surprise, bool) or not math.isfinite(float(world_model_surprise)):
        return {"ok": False, "error": "world_model_surprise must be finite"}
    surprise = float(world_model_surprise)
    if surprise < 0.0 or surprise > 1.0:
        return {"ok": False, "error": "world_model_surprise must be in [0.0, 1.0]"}
    try:
        payload = json.loads(str(payload_json or "{}"))
    except ValueError:
        return {"ok": False, "error": "payload_json must be valid JSON"}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "payload_json must be a JSON object"}

    path = _resolve_state_path(state_path)
    state = _read_state(path)
    tier, esc_reason = _effective_tier(state, ws, pb, surprise)
    idem = (idempotency_key or "").strip() or f"run_{secrets.token_hex(8)}"
    steps = _plan_steps(pb, payload, ws, idem)

    cid = str(decision_card_id or "").strip().lower()
    if tier in ("T1", "T2") and not (approved and _CARD_ID_RE.match(cid)):
        new_cid = _new_card_id()
        state["decisions"][new_cid] = {
            "decision_card_id": new_cid,
            "workspace_id": ws,
            "idempotency_key": idem,
            "playbook": pb,
            "trust_tier": tier,
            "batch_approvable": tier == "T1",
            "escalation_reason": esc_reason,
            "status": "open",
            "payload": payload,
            "steps_planned": len(steps),
            "created_at": _now_iso(),
        }
        _write_state_0600(path, state)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "mutated": False,
            "card_id": new_cid,
            "trust_tier": tier,
            "batch_approvable": tier == "T1",
            "escalation_reason": esc_reason,
            "steps_planned": len(steps),
        }

    receipt = _seal_receipt(
        state,
        ws=ws,
        playbook=pb,
        event_id=f"manual_{idem}",
        idem=idem,
        trust_tier=tier,
        steps=steps,
        decision_card_id=cid or None,
        approved_by=(approved_by or "operator").strip() if tier != "T0" else "autopilot_t0",
    )
    if cid and cid in state["decisions"]:
        state["decisions"][cid]["status"] = "approved"
        state["decisions"][cid]["receipt_id"] = receipt["receipt_id"]
    autonomy = (
        _record_autonomy(state, ws, pb, approved=True, edited=bool(edited))
        if tier != "T0"
        else _autonomy_snapshot(state, ws, pb)
    )
    _write_state_0600(path, state)
    return {
        "ok": True,
        "status": "executed",
        "mutated": True,
        "trust_tier": tier,
        "receipt_id": receipt["receipt_id"],
        "receipt": receipt,
        "earned_autonomy": autonomy,
    }


def hydra_rollback_receipt(
    receipt_id: str,
    workspace_id: str = "default",
    reason: str = "",
    approved: bool = False,
    decision_card_id: str = "",
    state_path: str = "",
) -> dict[str, Any]:
    """Verify receipt SHA-256 integrity and roll back a previously executed playbook.

    Fails closed behind a Decision Card gate before mutating receipt state.
    """
    ws = _valid_ws(workspace_id)
    if not ws:
        return {"ok": False, "error": "Invalid workspace_id"}
    rid = str(receipt_id or "").strip()
    if not rid:
        return {"ok": False, "error": "receipt_id is required"}

    path = _resolve_state_path(state_path)
    state = _read_state(path)
    receipt = state["receipts"].get(rid)
    if not receipt or receipt.get("workspace_id") != ws:
        return {"ok": False, "error": f"Receipt {rid!r} not found in workspace {ws!r}"}
    if receipt.get("record_type") == "rollback":
        return {"ok": False, "error": f"Receipt {rid!r} is already a rollback record"}
    if not _verify_receipt_hash(receipt):
        return {"ok": False, "error": f"Receipt {rid!r} failed SHA-256 integrity check"}
    if receipt.get("status") == "rolled_back":
        return {"ok": False, "error": f"Receipt {rid!r} is already rolled back"}

    cid = str(decision_card_id or "").strip().lower()
    if not (approved and _CARD_ID_RE.match(cid)):
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "mutated": False,
            "card_id": _new_card_id(),
            "receipt_id": rid,
            "rollback_steps_planned": len(receipt.get("rollback_plan") or []),
        }

    now = _now_iso()
    rb_reason = str(reason or "operator_rollback")[:240]
    rb_steps = [
        {**item, "executed": True, "executed_at": now}
        for item in (receipt.get("rollback_plan") or [])
    ]
    rb_receipt_id = f"rcpt_rb_{secrets.token_hex(8)}"
    current_head = str(state["receipt_heads"].get(ws) or GENESIS_HASH)
    rb_receipt: dict[str, Any] = {
        "schema": "aither.anb.receipt/v1",
        "record_type": "rollback",
        "receipt_id": rb_receipt_id,
        "workspace_id": ws,
        "playbook": receipt["playbook"],
        "event_id": receipt["event_id"],
        "idempotency_key": f"rb:{receipt['idempotency_key']}",
        "trust_tier": receipt["trust_tier"],
        "status": "rolled_back",
        "decision_card_id": receipt.get("decision_card_id"),
        "approved_by": "operator",
        "target_receipt_id": rid,
        "target_receipt_hash": receipt["receipt_hash"],
        "rollback_results": rb_steps,
        "rollback_reason": rb_reason,
        "rollback_decision_card_id": cid,
        "prev_hash": current_head,
        "created_at": now,
    }
    rb_receipt["receipt_hash"] = _compute_receipt_hash(rb_receipt)

    # Preserve R1's sealed receipt_hash; append chained rollback receipt off true head.
    receipt["status"] = "rolled_back"
    receipt["rolled_back_at"] = now
    receipt["rollback_receipt_id"] = rb_receipt_id
    state["receipts"][rb_receipt_id] = rb_receipt
    state["receipt_heads"][ws] = rb_receipt["receipt_hash"]
    _write_state_0600(path, state)
    return {
        "ok": True,
        "status": "rolled_back",
        "mutated": True,
        "receipt_id": rid,
        "rollback_receipt_id": rb_receipt_id,
        "rollback_steps": rb_steps,
        "target_receipt_hash": receipt["receipt_hash"],
        "receipt_hash": rb_receipt["receipt_hash"],
        "rollback_receipt": rb_receipt,
    }


def hydra_earned_autonomy_report(
    workspace_id: str = "default",
    playbook: str = "",
    state_path: str = "",
) -> dict[str, Any]:
    """Report Earned Autonomy metrics and promotion eligibility per playbook.

    Surfaces a 1-click promotion suggestion once >= 30 runs reach >= 95% untouched
    human acceptance. Hard T2 playbooks (terminate_kill_switch, cve_to_patch) are
    never eligible for promotion.
    """
    ws = _valid_ws(workspace_id)
    if not ws:
        return {"ok": False, "error": "Invalid workspace_id"}
    path = _resolve_state_path(state_path)
    state = _read_state(path)
    pb = str(playbook or "").strip()
    if pb:
        if pb not in PLAYBOOK_SET:
            return {"ok": False, "error": f"Unknown playbook {pb!r}"}
        return {"ok": True, "workspace_id": ws, "report": _autonomy_snapshot(state, ws, pb)}
    reports = {name: _autonomy_snapshot(state, ws, name) for name in PLAYBOOKS}
    eligible = [r for r in reports.values() if r["promotion_eligible"]]
    return {
        "ok": True,
        "workspace_id": ws,
        "reports": reports,
        "eligible_promotions": eligible,
    }
