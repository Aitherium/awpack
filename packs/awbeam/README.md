# awbeam — Sovereign Remote Desktop & AI Workstation Bridge (`awpack`)

Apache-2.0 control plane, health canary, browser rescue router, and support-assist tool pack for `awbeam` over AitherMesh.

> **Clean Licensing Boundary:** This pack ships **zero GPLv3 binaries**. Upstream [Sunshine](https://github.com/LizardByte/Sunshine) (GPLv3) and [Moonlight](https://moonlight-stream.org) (GPLv3) are orchestrated strictly as optional external high-FPS backends alongside AitherOS's Apache-2.0 `:9449` browser rescue viewer (`awnix-remote` / `aither-remote-win`).

## Tools (6)

- `awbeam_hosts` — Discover AitherMesh peers and probe Sunshine (`:47989`), browser rescue (`:9449`), and SSH (`:22`).
- `awbeam_host_health` — Inspect target host Sunshine `/serverinfo`, NVENC codec mask (`852225` NVENC vs `786689` software-only), elevated `gpu_host_agent` TDR/NVENC guard state, and rescue lane status.
- `awbeam_canary_nvenc` — Run a bounded `h264_nvenc` hardware canary to prove NVENC is not wedged.
- `awbeam_connect_info` — Recommend the optimal live transport (`sunshine_nvenc` vs `browser_rescue`) with exact AitherMesh URLs and commands.
- `awbeam_assist_session` — Inspect, request, or revoke TTL-scoped support-assist sessions (`view` or `control` with fail-closed approval).
- `awbeam_recover_host` — Diagnose or clear wedged `SUNSHINE_SERVER_BUSY` sessions and gate host-level resets behind explicit approval.
