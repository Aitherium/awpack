# Iris x Eusyra Studio Operating Mode Pack (`mode-iris-eusyra-studio`)

Composes `iris-studio`, `persona`, `aither-brain-mcp`, and `secure-mcp` with
beat-synced music-video / DarkMatter storyboard planning and Camelot DJ / Kimodo
51-bone VRM stage choreography cues.

## Install & Enable

```bash
adk pack validate ./awpack/packs/mode-iris-eusyra-studio
adk pack build ./awpack/packs/mode-iris-eusyra-studio -o ./dist
adk pack install ./dist/mode-iris-eusyra-studio-0.1.0.tar.gz
adk pack enable mode-iris-eusyra-studio
awsh mode use iris-eusyra-studio
```

## Tools (3)

- `studio_mode_status` — Verify composed packs, BYOK/creator license readiness,
  canonical `https://eusyra.com` engine availability (TLS-verified via system or
  AitherOS internal CA), and local fleet lanes.
- `studio_storyboard_plan` — Generate a beat-synced scene cue sheet +
  `iris_studio_generate_music_video` payload.
- `studio_dj_choreo_cue` — Camelot Wheel harmonic transitions, musical key
  mapping, and Kimodo 51-bone VRM/VRMA choreography cues.

## Verified Fleet Lanes

| Lane | Default URL | Env Override | Role |
| --- | --- | --- | --- |
| Public Studio | `https://eusyra.com` | `IRIS_STUDIO_URL` | Iris x Eusyra Creator Studio API |
| Local Iris | `https://127.0.0.1:8786` | `AITHER_IRIS_URL` / `AITHER_MEDIAFORGE_URL` | Local MediaForge / Iris node (TLS) |
| MicroScheduler | `https://127.0.0.1:8150` | `AITHER_MICROSCHEDULER_URL` | LLM & GPU lease router (TLS) |
| Media Plane-1 | `http://127.0.0.1:8098` | `AWZEAL_PLANE1_URL` | `awzeal-plane1` (Kimodo + Chatterbox) |
| Eusyra Sound | `http://127.0.0.1:4195` | `AITHER_EUSYRA_SOUND_URL` | Local DAW, mastering & publish vault |
