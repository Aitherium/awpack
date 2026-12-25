# Aither Flight Recorder ToolPack (`flight-recorder`)

First-party Apache-2.0 `awpack` ToolPack wrapping [`awblackbox`](https://pypi.org/project/awblackbox/) — the Zero-Video Perception Flight Recorder & Shadow-Replay Self-Tuner for `awdk`, `awsh`, and MCP agents.

## Privacy & Safety Invariants

- **Zero Raw Media:** Only structured telemetry frames (e.g. 21-point hand landmarks, 47-bone pose vectors, VAD/MFCC stats, DOM structural deltas, joint angles/torques) are ever frozen. Raw video frames, images, PCM audio, and password/secret text are hard-stripped before persistence.
- **Zero-Regression Shadow Replay:** Candidate config patches are evaluated deterministically against recorded incident clips before touching live state; any new forbidden action or regression fails closed (`safe_to_apply: false`).
- **Cryptographic Flight Receipts:** Incident clips and replay scorecards carry canonical SHA-256 digests and Ed25519 signatures (via `awseal` / `cryptography` / PyNaCl) verified fail-closed by `bb_verify_receipt`.

## Tools

| Tool | Purpose |
|---|---|
| `bb_diagnostics` | Inspect live perception/control KPIs, passive anomalies (`high_jitter`, `stuck_standby`, `high_unknown_rate`, `high_undo_after_action`), ring depth, and 180s canary rollback status. |
| `bb_capture_incident` | Freeze recent structured frames from a flight-recorder ring or clip payload into a labeled zero-video incident clip and emit a canonical signed flight receipt. |
| `bb_shadow_replay` | Deterministically shadow-replay a candidate config patch against recorded incident clips without mutating live config; returns before/after metrics, regressions, and `safe_to_apply` verdict. |
| `bb_diagnose_escalate` | Diagnose captured incident clips, propose sanitized parameter patches (with optional sovereign AI proposer), or emit a ready-to-paste `code_level_escalation` `pytest` reproducer when parameter tuning cannot fix the root cause. |
| `bb_verify_receipt` | Verify a flight receipt JSON file or inline payload fail-closed (canonical SHA-256 digest + Ed25519 signature + optional pinned public key). |
| `bb_canary_rollback` | Inspect 180-second live canary status or atomically roll back to a previous versioned config snapshot in `tune-history.jsonl`. |

## Lifecycle

```bash
adk pack validate awpack/packs/flight-recorder
adk pack dev awpack/packs/flight-recorder
adk pack build awpack/packs/flight-recorder -o ./dist
adk pack install ./dist/flight-recorder-0.1.0.tar.gz
adk pack enable flight-recorder
```

## Shadow-Replay CI Gate

Use the reusable GitHub Actions workflow `.github/workflows/awblackbox-shadow-replay.yml` to block any pull request that regresses captured zero-video incident clips:

```yaml
jobs:
  shadow-replay:
    uses: Aitherium/AitherOS/.github/workflows/awblackbox-shadow-replay.yml@develop
    with:
      clips_dir: tests/fixtures/incident_clips
      config_path: config/baseline.json
      candidate_path: config/candidate.json
```

## License

Apache-2.0
