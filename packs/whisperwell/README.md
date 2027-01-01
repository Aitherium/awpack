# whisperwell

First-party sovereign team chat toolpack for **Whisperwell** — Zulip `/api/v1/*`
protocol-compatible team chat running over **`AitherRelayZulip`**, **`openaw.org`
Workspaces**, self-hosted Whisperwell, or upstream **Zulip** (Apache-2.0).

## Compatible Backends

The exact same stdlib-only tools work unchanged against any Zulip `/api/v1/*` server:

- **AitherRelayZulip:** `https://whisperwell.example.com`
- **openAW Workspaces:** `https://www.openaw.org/api/projects/<space-slug>/whisperwell`
- **Self-hosted Whisperwell / Zulip:** `https://chat.example.com`
- **Offline / Sovereign Ledger:** omits `WHISPERWELL_URL` and stores state in a `0600`
  JSON ledger (`~/.aither/whisperwell/whisperwell_ledger.json`)

## Included Agent Tools (v0.1.0, stdlib-only)

1. **`whisperwell_list_streams`** — Lists subscribed streams and optional stream topics.
2. **`whisperwell_read_messages`** — Reads or searches messages with Zulip `narrow`
   filters (`stream`, `topic`, `sender`, `search`).
3. **`whisperwell_send_message`** — **Decision-Card-gated** stream/topic or DM send.
4. **`whisperwell_broadcast`** — **Decision-Card-gated** multi-stream announcement
   broadcast.
5. **`whisperwell_create_stream`** — **Decision-Card-gated** stream creation and
   subscription.
6. **`whisperwell_quadlet_render`** — Renders secret-free Podman Quadlet + ZeroAuthy
   OIDC + tunnel-routes snippets.

## Security Invariants

- Fail-closed Decision Card gating (`approved=True` + non-empty `decision_card_id`) on
  all write tools.
- Strict `https://` URL validation with SSRF blocklist (`127.0.0.0/8`, RFC1918,
  link-local, CGNAT `100.64.0.0/10`, `::ffff:*`, cloud metadata hosts).
- `_NoRedirect` handler refusing HTTP 3xx redirects so API keys never pivot origins.
- 2 MiB (`2_097_152` byte) response cap and CR/LF header sanitization.

## Validation & Tests

```bash
adk pack validate --first-party ./awpack/packs/whisperwell
pytest ./awpack/packs/whisperwell/tests
```
