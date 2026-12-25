# awconnect (`awcopilot`)

The browser half of the stack.

`awcopilot` (pack ID `awconnect`, formerly `AitherConnect` / `awconnect`) hands an agent the page you are looking at, and gives you a menu to act on it, without copying and pasting. It pairs over loopback (`127.0.0.1`) to a local `awdk` daemon; when no daemon answers, you can use local/BYOK providers in Options or fall back to cloud.

- Extension: [Chrome Web Store](https://chromewebstore.google.com/detail/awcopilot/peeojgjhjficedkncdejbfnacooodbak) (ID: `peeojgjhjficedkncdejbfnacooodbak`)
- Source mirror (`LicenseRef-MITNC-1.0` — MIT + NO CLAUDE License, source-available): [github.com/Aitherium/awcopilot](https://github.com/Aitherium/awcopilot)
- Current manifest version: `5.2.2` (`awcopilot`, Manifest V3, Chromium 116+)
- Unpacked extension ID (pinned RSA key in `dist/manifest.json`): `hlmfknhcfhjjngckfpacgleffckpmphe`
- Native messaging host: `com.aitherium.awconnect`

## Install

Install from the [Chrome Web Store](https://chromewebstore.google.com/detail/awcopilot/peeojgjhjficedkncdejbfnacooodbak), or clone `https://github.com/Aitherium/awcopilot` and **Load unpacked** from its `dist/` directory in `chrome://extensions` (or `edge://extensions`).

Then start a local loopback daemon and install the native messaging host **before** expecting it to pair:

```bash
pip install awdk
adk harness ensure                                    # loopback :8362 (Linux/WSL2) or :8363 (Windows)
adk awconnect native-host --install-manifest          # installs com.aitherium.awconnect manifest
adk awconnect pair pending && adk awconnect pair approve <code>
```

## Traps

- **"No awdk daemon answered …; using Cloud" means exactly that.** The extension is working, and your pages are going somewhere other than your machine. If you wanted local-only, start the daemon (`adk harness ensure`) or configure local Ollama (`http://127.0.0.1:11434`) in Options.
- **A page shared is a page shared.** Whatever the agent can read here, it can read — including anything on screen that is not part of the task.
- **Browser support:** Works on Chromium 116+ browsers (Chrome, Edge, Brave, Arc). Not published on Firefox Add-ons (AMO).

## What this pack does not do

It declares no tools. `awconnect` / `awcopilot` is a client surface; the capabilities behind it belong to the daemon it pairs with.
