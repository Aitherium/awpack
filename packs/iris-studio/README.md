# Iris x Eusyra Creator Studio (`iris-studio`)

First-party creator tool pack for **Iris x Eusyra Creator Studio**
(`https://iris.a30.run` · `https://iris.aitherium.com/studio`).

## Tools (7)

- `iris_studio_engines` — Check live Art (SANA-Sprint TRT), Music (ACE Music V1 Flash), and Music Video readiness.
- `iris_studio_generate_art` — Submit Art generation jobs (`POST /api/studio/art/generate`).
- `iris_studio_generate_music` — Submit Music tracks (`POST /api/studio/music/generate`).
- `iris_studio_generate_music_video` — Render end-to-end H.264/AAC Music Videos (`POST /api/studio/music-video/generate`).
- `iris_studio_job_status` — Poll job progress and signed artifact download URLs.
- `iris_studio_list_jobs` — List recent renders for your Creator License.
- `iris_studio_mcp_config` — Emit `.mcp.json` for `https://iris.a30.run/mcp` and `https://pair.aitherium.com`.

## Quickstart

```bash
export IRIS_CREATOR_LICENSE="<your-creator-license>"
adk pack validate ./awpack/packs/iris-studio
adk pack build ./awpack/packs/iris-studio -o ./dist
adk pack install ./dist/iris-studio-0.1.0.tar.gz
adk pack enable iris-studio
```

Request a Creator License at `https://iris.a30.run`, or pair an external agent
via `https://pair.aitherium.com`.
