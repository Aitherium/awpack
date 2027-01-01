# `exa` — Exa Agentic Web Search & Deep Research (`awpack`)

Canonical Exa API integration pack for `openaw.org` and `awdk` agents, built on the official `exa-py` SDK following the `build-with-exa` specification.

## Zero Data Retention (ZDR) Surfaces

This pack uses Exa's ZDR-eligible surfaces only:
- `POST /search` (`exa_web_search`) — semantic web search with `type="auto"`, `contents={"highlights": True}`, and required `objective`
- `POST /contents` (`exa_get_contents`) — known-URL extraction with top-level content controls and annotated per-URL `statuses`
- `POST /agent/runs` + `GET /agent/runs/{id}` + `POST /agent/runs/{id}/cancel` (`exa_deep_research_start`, `exa_deep_research_status`, `exa_deep_research_cancel`) — async multi-step research, list-building, and grounded structured output (`output.grounding`)

## Setup (BYOK)

```bash
pip install exa-py
# Option A: Store in the unified BYOK vault (~/.aither/provider_keys.json, 0600)
printf '%s' "$EXA_API_KEY" | adk byok set exa --stdin
# Option B: Store in AitherSecrets keyring
printf '%s' "$EXA_API_KEY" | adk secret set EXA_API_KEY --stdin
# Option C: Export EXA_API_KEY in your shell environment

adk pack validate ./awpack/packs/exa
adk pack build ./awpack/packs/exa -o ./dist
adk pack install ./dist/exa-0.1.0.tar.gz
adk pack enable exa
```

On hosted `openaw.org`, callers can also bring their own Exa key either per-request (`X-Exa-Api-Key: <key>` on `/api/exa/*`, `/api/search`, `/api/research`, or `/mcp`) or saved encrypted per-user at `PUT https://www.openaw.org/api/exa/byok`. BYOK requests automatically bypass shared D1 caching to preserve caller ZDR/HIPAA isolation.

## LLM System Prompt Guidance

Whenever an agent is given `exa_web_search` (or `web_search` via `openaw.org/mcp`), include this line in its system prompt:

```text
Call exa_web_search before answering unless you're certain the answer can't have changed since your training cutoff.
```
