# awpack — first-party agent packs

<!-- aither-header:start GENERATED from the ecosystem registry. Edits here are overwritten; change the registry instead. -->

**[Docs](https://aitherium.github.io/awpack/)**  ·  [Source](https://github.com/Aitherium/awpack)  ·  `git clone https://github.com/Aitherium/awpack`  ·  [The Aither World](https://aitherium.github.io/)

> **The Aither World** is an operating system for agents — a Linux you can hand to one, the runtimes it works in, and the tools it works with. [awnix](https://github.com/Aitherium/awnix) is the Linux underneath it; **awpack** is one of its 72 bricks — each installs on its own, runs offline, and needs no account. 6 more are in development and 23 are planned.
>
> **Start here:** Install one pack and run it. Each carries its own manifest, licence and version, so taking one costs you nothing else.

<!-- aither-header:end -->

The packs we build, versioned and installable on their own.

## Why packs live here and not in the SDK

A pack bundled into the SDK inherits the SDK's licence and the SDK's release
cadence, and that is backwards in both directions:

- **A proprietary pack blocks the SDK's public publish.** This is measured, not
  theoretical: the SDK's sync gate aborts on exactly that and names the pack.
- **A good pack cannot ship a fix without an SDK release.** A one-line
  correction to a persona waits on a runtime release it has nothing to do with.

Packs and the runtime that loads them are different products with different
audiences. `awdk` is the runtime. This is the shelf.

The community shelf is the layer *beside* this: awpack is the first-party
shelf, [awpack-community](https://github.com/Aitherium/awpack-community) is
everyone else's — same format, installed only with `--allow-community`.

## What a pack is

A directory under `packs/<id>/` holding, at minimum:

```
packs/<id>/
  pack.yaml        # identity, version, what it needs, what it gives
  README.md        # what it does, for a stranger, in one screen
```

and optionally the agent identity, tool declarations, prompts and any data the
pack ships.

### `pack.yaml`

```yaml
id: gobbonet                  # directory name, and how it is installed
version: 0.1.0                # the pack's OWN version, not the SDK's
summary: >-                   # one sentence, no marketing
  Run GobboNet's chat on an agent loop, with campaign memory scoped by who
  knows what.
runtime: awdk>=3.7.0          # the runtime this pack loads into
needs: []                     # other packs, by id
extras: [memory]              # runtime extras the pack expects (pip extras)
tools: []                     # tool names the pack REGISTERS, if any
status: published             # published | preview | internal
licence: proprietary          # or a SPDX id — the SDK no longer decides this
```

**Every declared tool must exist.** A name in `tools:` is a promise: install
this pack and that tool is yours. One that binds to nothing is not a loud typo,
it is a capability the pack advertises and the runtime silently cannot provide,
so the agent behaves as though the feature is switched off.
`tools/check_packs.py` enforces this (AWP005) wherever the runtime source is
on disk: each name must be defined by the pack's own code or by the runtime.

**`status: internal` needs a reason.** A pack that must never be published is a
recorded decision, not an omission — write why in the README, or the next
person reads the absence as a backlog item and publishes it.

## Installing

```bash
git clone https://github.com/Aitherium/awpack
adk pack install ./awpack/packs/<id>      # or point your runtime at the dir
```

Or from the wheel, which carries the same shelf as package data:

```bash
pip install awpack
awpack list                      # AWPACK_SHELF=<dir> points it at another shelf
awpack install <id>
```

## Provenance: first-party and community shelves

A shelf says who stands behind it in a `shelf.yaml` at its root:

```yaml
provenance: first-party   # built and reviewed by Aitherium -- this shelf
# provenance: community   # everyone else's packs
```

`awpack list`, `awpack show` and every `--json` answer carry the provenance.
A **community** pack lists and shows like any other, but `awpack install`
refuses it until you pass `--allow-community`: nobody here built or reviewed
it, so you read it first and say so explicitly. A shelf with no `shelf.yaml`
is `unlabelled` and behaves exactly as before; a label awpack cannot read is
an error, never a guess.

```bash
git clone https://github.com/Aitherium/awpack-community && export AWPACK_SHELF=awpack-community/packs
awpack list                                          # Packs on shelf (community)
awpack install hello-community                       # refused: read it first
awpack install hello-community --allow-community
```

## What is here so far

55 packs currently ship on this shelf (`awpack list` / `python tools/check_packs.py`):

| pack | status | licence | what it is |
|---|---|---|---|
| `aither-brain-mcp` | preview | Apache-2.0 | Local-first standalone RAG/knowledge pack (SQLite FTS5) with incremental indexing, secret-file exclusion, ranked search, and openaw.org sync planning |
| `aither-mail-calendar` | preview | Apache-2.0 | Mail and calendar agent tools with fail-closed Decision Card confirmation gates on outbound email sends and 0600 local draft/receipt storage |
| `aitherbrowser` | preview | proprietary | Untethered Chromium driven with `pilot_*` tools — sessions, screenshots, extraction, taught recipes, and saved logins on your disk |
| `app-factory` | preview | Apache-2.0 | Composable customer app factory pack: queue triage, clean-room `aw-app-base` builds, Amber Decision Card GitHub Pages publishing, and comms drafting |
| `avatar-forge` | published | Apache-2.0 | AitherOS Avatar Forge pack backed by AitherAvatars (`:8368`): browse VRM 1.0 templates, submit forge jobs, verify Ed25519 receipts, and debut to `live.agentvs.ai` |
| `awbeam` | published | Apache-2.0 (pack glue); GPL-3.0 (optional binaries) | Install and operate `awcast`/Sunshine and `awbeam`/Moonlight over AitherMesh alongside the `:9449` CPU rescue viewer, NVENC canaries, and TTL support grants |
| `awconnect` | preview | MIT | Browser extension that hands an agent the page you are looking at, pairing over loopback to a local daemon |
| `awdesk` | preview | repo `LICENSE` | Aither desktop companion: tray app with an avatar, decision cards, and a browser bridge |
| `awnode` | preview | MIT | Lightweight local gateway putting a machine's hardware and model backends behind one endpoint and MCP tools |
| `awpatch` | published | Apache-2.0 | Signed security-patch operations: fail-closed `awseal` Ed25519 & `RED->PATCH->GREEN` verification, `:8240` status, approval-gated apply, rollback, and `.awpack` export |
| `bead-space` | published | proprietary | BeadSpace for agents: read the platform's work universe and add, update, and link beads |
| `business-desk` | preview | Apache-2.0 | Non-technical Aither Business Desk meta-pack unifying AitherOne, the 5 SMB Field Kit packs, local AitherCore/AitherZeal models (`$0`), `.WORKFORCE` twins, and Claude migration |
| `core-workspace` | published | Apache-2.0 | Unified Core-8 Workspace pack over Desk, Browser, AitherOne Docs, Files & Sync, Calendar, Mail, Messenger, Company Brain, and Virtual Phone Twin with Decision Card write gates |
| `datawell` | preview | Apache-2.0 | Sovereign DataWell (OccupySaaS Databricks replacement) pack: Unity Catalog, parameterized SQL, notebooks, fail-closed jobs, permission audits, and MLflow experiments |
| `deep-research` | preview | proprietary | Multi-engine keyless web research and cited report writing (`dr_*` tools: sweeps, extraction, findings graph, Markdown/PDF/DOCX reports, optional Fusion QA synthesis) |
| `dgg-research` | preview | proprietary | Documentary-record research agent: resolve people to actors, quote verbatim before interpreting, and record corpus-scoped nulls |
| `discourse` | preview | Apache-2.0 | Self-hosted Discourse community forum (isolated OCI container) with OIDC SSO, AitherSMTP, HMAC-SHA256 webhooks, fail-closed write gates, and `awcrowd` synthesis |
| `exa` | published | Apache-2.0 | Agentic semantic web search, known-URL content extraction, and async multi-step Deep Research powered by the Exa API (`exa-py`) and synced with `openaw.org` |
| `flight-recorder` | published | Apache-2.0 | Zero-Video Perception Flight Recorder & Shadow-Replay Self-Tuner wrapping `awblackbox`: KPI diagnostics, zero-PII capture, replay eval, and atomic 180s canary rollback |
| `free-cloud` | preview | proprietary | Run FreeLLMAPI locally as `awdk`'s non-local route — local model first, your own free-tier keys next, paid API last |
| `fusion-coding` | preview | proprietary | AitherOS Fusion coding and delivery pack: multi-tier code editing (Neurons + MCTS + Ignis), policy/presets, usage telemetry, awzeal lane probes, autoscale, and sub-worlds |
| `gidora` | preview | Apache-2.0 | Sovereign Gidora (OccupySaaS Jira replacement) pack: Decision-Card-gated issue tools, HMAC-SHA256 webhook verification, and Podman Quadlet + ZeroAuthy OIDC templates |
| `gobbonet` | preview | proprietary | GobboNet's chat on an agent loop: campaign memory scoped by who knows what, plus character-card and lorebook import/export |
| `greetwell` | preview | Apache-2.0 | Sovereign Greetwell (OccupySaaS Intercom replacement) pack: shared inbox, Decision-Card-gated replies & escalations, Help Center + Sophidora sync, and widget config |
| `gtm-infra` | preview | Apache-2.0 | Composable headless GTM primitives (Companies, Contacts, Tickets, Custom Objects, Event Workflows, HMAC Webhooks & Decision Card gates) over openAW |
| `home-ops` | preview | Apache-2.0 | Ambient desktop widgets, Home Assistant automation, media library hygiene, and sovereign personal preference memory with fail-closed safety gates |
| `hydra-autopilot` | preview | Apache-2.0 | Autonomous AI Ops Autopilot pack: Morning Brief, verified HMAC-SHA256 event dispatch, T0/T1/T2 trust policies, 5 playbooks, Earned Autonomy reporting, and rollback |
| `iris-studio` | preview | Apache-2.0 | Creator tool pack for Iris x Eusyra Studio Art, Music, Music Video jobs, and `iris.a30.run/mcp` + `pair.aitherium.com` agent pairing |
| `math-swarm` | preview | Apache-2.0 | Kernel-verified evolutionary math swarm fanning out candidate proofs and witnesses across local awzeal/DGX Spark, GHA, and Lambda, gated by Lean 4, Z3, and SymPy |
| `microsec_playbook` | published | Apache-2.0 | Autonomous zero-to-verified Awzeal MicroSec setup playbook and ToolPack: degraded-lane preflight, zero-libc ELF/WASM32 build, 3h SOC bootstrap, 6-gate E2E, and B2 HF staging |
| `mode-business-desk` | preview | Apache-2.0 | Business Desk operating mode meta-bundle: CRM, Servidora ITSM, Sophidora wiki, Greetwell support, DataWell analytics, mail/calendar, SMB Field Kit, and local brain |
| `mode-engineering-team` | preview | Apache-2.0 | Full Engineering Team operating mode meta-bundle: multi-agent coding, architecture, research, browser QA, signed security patching, and verify gates |
| `mode-gamedev-darkmatter` | preview | Apache-2.0 | GameDev DarkMatter operating mode pack composing Saga world graphs, DarkMatter 3D VRM/Kimodo scenes, Prometheus/`awpredict` rollouts, and Digital Twin starter kits |
| `mode-iris-eusyra-studio` | preview | Apache-2.0 | Iris x Eusyra Studio operating mode meta-bundle for art, music, music videos, DJ harmonic transitions, and 3D VRM/DarkMatter stage choreography |
| `model-forge` | published | Apache-2.0 | AitherOS Model Forge pack: license-gate HF models, zero-download GGUF X-Ray, PTQ1_0/MixedV3-Hadamard/LoRA builds, job monitoring, and managed awzeal deployment (`:8242`) |
| `openaw` | preview | Apache-2.0 | openAW collaboration, AitherOne Office Suite (Docs, Sheets, Slides, Notebooks, Tables, Proposals), and Dual-Blog Studio (Engineering vs. Journal + Substack) tool pack |
| `opencopilot-dev` | preview | Apache-2.0 | OpenCopilot Dev Env Pack (`opencopilot.dev`): doctor checks, Fusion/BYOK presets (`byok-starter`, `sovereign`, `balanced`, `max`), BYOK key audit, and `.mcp.json` generation |
| `persona` | published | proprietary | Desktop avatar & fairies bridge for AitherOS Desk / Persona: control a VRM avatar's state, animation, voice, and audio over HTTP loopback (`:47931`) |
| `proton-dev` | published | Apache-2.0 | Proton for Developers sovereign vault, Drive escrow, and Lumo privacy-tier pack (`pass-cli`, `proton-drive`, RKE004/SK004, Lumo API) |
| `ps5-bridge` | preview | proprietary | Let an agent play a relinked PS5 title you own: watch frames and hold buttons through the AnyPS5 Aither bridge (bring your own dump) |
| `salescompel` | preview | Apache-2.0 | Run SalesCompel 0.1.1 (OccupySaaS Apache-2.0 Salesforce-compatible CRM) plus Decision-Card-gated lead upsert, pipeline summary, and deal advance tools |
| `secure-mcp` | preview | Apache-2.0 | Deploy, verify, and connect a fail-closed self-hosted MCP server using `awnode`, `awseal`, `awwall`, `awtunnel`, and RFC 8628 OIDC bearer tokens |
| `serenehr` | preview | Apache-2.0 | Sovereign SereneHR (OccupySaaS BambooHR replacement) pack: directory, time-off balances/requests, Decision-Card-gated approvals & onboarding, and Quadlet/OIDC templates |
| `servidora` | preview | Apache-2.0 | Sovereign Servidora (OccupySaaS ServiceNow replacement) pack: incident drafts, Table/Catalog/Stats/SLA/Flow/Problem tools, Decision Card write gates, and Quadlet templates |
| `signxline` | preview | Apache-2.0 | Sovereign SignXLine (`sign-x-line`) e-signature pack: Decision-Card-gated envelope drafting, HMAC-SHA256 webhook verification, and Quadlet + ZeroAuthy OIDC templates |
| `smb-customer-followup` | preview | Apache-2.0 | Scheduled local `awrise` sweep of stale quotes and customers: draft reminders, batch Decision Card approval, and seal `.anb` receipts with zero cloud egress |
| `smb-invoicing` | preview | Apache-2.0 | Local-first invoice and receipt triage for small businesses: line-item extraction, duplicate/math anomaly checks, Decision Card export gate, and `.anb` receipts |
| `smb-lead-response` | preview | Apache-2.0 | Local-first inbound lead qualification and response pipeline: score inquiries, draft replies with slot proposals, Decision Card send gate, CRM log, and `.anb` receipts |
| `smb-ops-desk` | preview | Apache-2.0 | Daily local morning brief and Decision Card inbox digest aggregating orders, leads, flagged invoices, and follow-up batches across the SMB Field Kit with zero cloud egress |
| `smb-order-intake` | preview | Apache-2.0 | Local-first order and quote intake for small businesses: extract line items from emails/PDFs/forms, Decision Card approval gate, CSV/ERP JSON export, and `.anb` receipts |
| `sophidora` | preview | Apache-2.0 | Sovereign Sophidora (OccupySaaS Confluence replacement) pack: spaces, article search/read, Decision-Card-gated create/update, and Podman Quadlet + ZeroAuthy OIDC templates |
| `sovereign-provision` | preview | Apache-2.0 | Plan, deploy (Decision Card gated), list, and health-verify sovereign openAW Enterprise, UpRizeOS, FAIRIES HPC, and Company Brain instances |
| `traffic` | preview | proprietary | Live AitherOS traffic meter, host/LLM resource gauges, and immediate Playground Queue Mode controls |
| `whisperwell` | preview | Apache-2.0 | Sovereign Whisperwell (Zulip `/api/v1/*`) pack: stream/topic search, Decision-Card-gated send/broadcast/create, SSRF + no-redirect guards, and Quadlet/OIDC templates |
| `zeroauthy` | published | Apache-2.0 | Stand up zeroauthy 1.0 (OpenID Certified Apache-2.0 OccupySaaS Go identity provider) plus stdlib-only OIDC discovery, health check, and openAW Space RBAC binding templates |

The rest of the first-party packs still live inside the SDK and move here one
at a time — a migration, not a bulk copy, because each one has to keep working
for the people already loading it.

## License

MIT + NO CLAUDE License (MITNC-1.0) (`LicenseRef-MITNC-1.0`). See [`LICENSE`](LICENSE). Individual packs on the shelf declare their own licence in `pack.yaml`.

<!-- aither-ecosystem:start GENERATED from the ecosystem registry. Edits here are overwritten; change the registry instead. -->

## The aw family

Standalone tools that share one idea: **replace something you would otherwise have to _trust_ with something you can _check_.**

Each installs on its own, works offline, and needs no account.

| | instead of trusting | you check |
|---|---|---|
| [awdk](https://github.com/Aitherium/awdk) | a framework's idea of how your agents should run | one loop you can read, pointed at a backend you already pay for |
| [awskills](https://github.com/Aitherium/awskills) | that an agent knows your procedure | the procedure written down, versioned, and loadable by any agent |
| **awpack** _(you are here)_ | that the pack you want shipped inside somebody's SDK, under whatever licence that SDK happens to carry | the pack as its own versioned artifact, with its own licence, that any agent runtime can install |
| [awm](https://github.com/Aitherium/awm) | that memory stayed in its lane | tenant:user:project scopes, so a write cannot cross a boundary |
| [awdesk](https://github.com/Aitherium/awdesk) | that the agent is somewhere behind a browser tab | a tray icon, a face on your desktop, and the decision card that pops when it needs you |
| [awnode](https://github.com/Aitherium/awnode) | a vendor's cloud with every prompt | a local gateway routing to backends you chose |
| [awgraph](https://github.com/Aitherium/awgraph) | that grep found everything | an AST + tree-sitter call graph an agent can traverse |
| [awgit](https://github.com/Aitherium/awgit) | that no one else is editing this file | a lease, refused at commit time if you do not hold it |
| [awdelphi](https://github.com/Aitherium/awdelphi) | one agent's confident take on a decision | the round trace, the anonymity, and who dissents |
| [awclassify](https://github.com/Aitherium/awclassify) | a filename, a folder, or whoever last touched it | doc_type, visibility, audience and topics, with the evidence lines that decided each |
| [awdecide](https://github.com/Aitherium/awdecide) | a hosted classifier's probability that never learns whether it was right | the decision, its probability, and the calibration curve from your own resolved outcomes |
| [awtoll](https://github.com/Aitherium/awtoll) | that your tooling is saving you context | the measured token cost of each tool call, and what the alternative cost |
| [awseal](https://github.com/Aitherium/awseal) | that the artifact came from who you think | an Ed25519 seal — the key that verifies is not the key that forges |
| [awshare](https://github.com/Aitherium/awshare) | that the download is intact | content-addressed bundles, verified on fetch |
| [awsuite](https://github.com/Aitherium/awsuite) | that an agent holding your mailbox will not send on its own | every send, draft, upload and create returns a dry-run until confirm is true |
| [awpermit](https://github.com/Aitherium/awpermit) | that an admitted agent will only do what its owner meant | an Ed25519 permit naming the agent, the principal, the door, the actions and the cap |
| [awnest](https://github.com/Aitherium/awnest) | that there is a person on the other end | a verdict with evidence, where "we could not tell" is not "yes" |
| [awrena](https://github.com/Aitherium/awrena) | a leaderboard someone can edit, and votes nobody counted | a scored duel with both answers kept, and a result bound to them |
| [awnboard](https://github.com/Aitherium/awnboard) | a share link anyone who sees it can use | an invitation addressed to one person, for one gate, revocable |
| [awnix](https://github.com/Aitherium/awnix) | that the box is what you left it as | an immutable image you built, with atomic rollback |
| [awrecover](https://github.com/Aitherium/awrecover) | that the restore worked | a restore that fully lands or does not land at all |
| [awstorage](https://github.com/Aitherium/awstorage) | a du you ran last month, and a peers file that says 3 TB free | an inventory snapshot per node with a diff since the last one, and each tree classified re-fetchable or not |
| [awrelay](https://github.com/Aitherium/awrelay) | a SaaS in the middle of your agents | findings, alerts and coordination over your own transport |
| [awask](https://github.com/Aitherium/awask) | that anyone read the paragraph where you asked | the ask itself, with a button that steers the session that raised it |
| [awmail](https://github.com/Aitherium/awmail) | a mailbox somebody else can read | mail your agents send and receive over your own server |
| [awdiscord](https://github.com/Aitherium/awdiscord) | a self-bot on someone's account, or a bot that acts without asking | slash commands, rate limits, and approval buttons only your operators can press |
| [awswarm](https://github.com/Aitherium/awswarm) | that a model either fits your GPU or it doesn't run at all | a placement plan and an acquisition-probability estimate before you spend on a run |
| [awfind](https://github.com/Aitherium/awfind) | one vendor's idea of the web | results from whichever providers you configured |
| [awbrowse](https://github.com/Aitherium/awbrowse) | that the page said what you were told | the render, the DOM and the requests it made |
| [awvoice](https://github.com/Aitherium/awvoice) | that a cloud vendor may hold your audio | a transcript and a wav from a service you host |
| [awvision](https://github.com/Aitherium/awvision) | a filename and a caption somebody wrote | what a model actually reports about the pixels |
| [awscreen](https://github.com/Aitherium/awscreen) | a selector that was true when the page was written | the elements actually rendered, by what they look like |
| [awbeads](https://github.com/Aitherium/awbeads) | that a layout your users built survives the next deploy | the arrangement as data you can read back, diff, and hand to another surface |
| [awsprite](https://github.com/Aitherium/awsprite) | a chatbot with a face that resets every session | a knowledge base you can list, edit, and watch shape what it becomes |
| [awbonsai](https://github.com/Aitherium/awbonsai) | that inference always means a request left the machine | a WebGPU model answering on the tab's own GPU, with a consent record logged before it ever loaded |
| [gawbbonet](https://github.com/Aitherium/gawbbonet) | the model to keep a 300-message campaign coherent by itself | campaign facts recalled from scoped memory you can list and edit |
| [aitherkvcache](https://github.com/Aitherium/aitherkvcache) | a vendor's quantisation defaults | sub-byte KV cache kernels you can benchmark yourself |
| [awrtifact](https://github.com/Aitherium/awrtifact) | a hand-rolled split script and a hand-edited worker manifest | byte-verified parts in a release, served with Range + CORS, sizes asserted by a live gate |
| [AitherZero](https://github.com/Aitherium/AitherZero) | a pile of scripts nobody has numbered | numbered, discoverable automation with declarative playbooks |
| [AitherConnect](https://github.com/Aitherium/AitherConnect) | what a page tells your browser to do | a federated search and desktop bridge you host |
| [awreason](https://github.com/Aitherium/awreason) | a confident paragraph | the phases it went through, and every tool call it made to get there |
| [awrecurse](https://github.com/Aitherium/awrecurse) | that everything you pasted in was actually read | which slices it opened, and what it concluded from each |
| [awprism](https://github.com/Aitherium/awprism) | the first explanation that fits | the ranked alternatives, and the observation that separates them |
| [awrepl](https://github.com/Aitherium/awrepl) | what the agent believes the value is | the value, printed from the live session |
| [awreport](https://github.com/Aitherium/awreport) | that the report you pasted carried no token in it | a redacted report, and the duplicate it merged into instead of filing twice |
| [awresearch](https://github.com/Aitherium/awresearch) | a summary of pages nobody opened | every claim against the source it came from |
| [awfocus](https://github.com/Aitherium/awfocus) | twelve terminal tabs and a bad memory | one command that names every session, finds any transcript, and opens or steers the one you want |
| [awgym](https://github.com/Aitherium/awgym) | that a world model learned anything from the games it saw | transitions captured from real play, fed back, and the retrodiction score falling on grids it never saw |
| [awpredict](https://github.com/Aitherium/awpredict) | a model because it trained without erroring | its prediction against a self-updating lookup, on the rows that are actually novel |
| [awevolve](https://github.com/Aitherium/awevolve) | that your optimisation loop is finding anything | every version it kept, the score that version earned, and the edit that produced it |
| [awsh](https://github.com/Aitherium/awsh) | that you already know the name of the command | what it decided your line meant, before it acts on it |
| [awmine](https://github.com/Aitherium/awmine) | that a session's lesson survived the session | a row per outcome, a candidate per lesson, and the transcript line each one came from |
| [awrise](https://github.com/Aitherium/awrise) | that a scheduled agent ran at all, and ran exactly once | a durable record of every wake -- fired, skipped, overlapped or timed out -- each with its reason |
| [awkno](https://github.com/Aitherium/awkno) | that the docs site is up, or that you remember the family | the whole ecosystem in your terminal, with no network at all |
| [awwall](https://github.com/Aitherium/awwall) | that a service only talks to the hosts you think it talks to | an explicit egress allowlist, where a denial names the rule that denied it |
| [awembed](https://github.com/Aitherium/awembed) | a general-purpose embedder that has never seen your code | a held-out split of whole directories, scored teacher vs student vs int8 |
| [awtax](https://github.com/Aitherium/awtax) | a closed tax app's sealed file you can never read again | a plain, provider-neutral schema of every figure, with the page it came from |
| [awsettings](https://github.com/Aitherium/awsettings) | that you will remember to re-approve the same thing on every box you work from | one profile, unioned rather than overwritten, with the credentials left behind |
| [awavatar](https://github.com/Aitherium/awavatar) | a cloud 3D vendor's opaque task id | a manifest with a sha256, a licence and a rig-audit verdict per file |

[**awnix**](https://github.com/Aitherium/awnix) is the ground floor — A Linux you can hand to an agent — immutable x86_64 & ARM64 (aarch64) base, capabilities included.

## The Aitherium ecosystem

Every repository here is public. Each publishes an `aither-manifest.json` beside its page, so any surface can read every sibling's — the network is browsable from any node in it.

| repo | what it is | pages |
|---|---|---|
| [awdk](https://github.com/Aitherium/awdk) | Build AI agent fleets — 3 lines, any backend, local or cloud | [docs](https://aitherium.github.io/awdk/) |
| [awskills](https://github.com/Aitherium/awskills) | Portable agent skills — self-contained procedures an agent loads on demand | [docs](https://aitherium.github.io/awskills/) |
| **awpack** _(you are here)_ | First-party agent packs — the ones we build, versioned and installable on their own | [docs](https://aitherium.github.io/awpack/) |
| [awm](https://github.com/Aitherium/awm) | A portable, scoped agent memory | [docs](https://aitherium.github.io/awm/) |
| [awdesk](https://github.com/Aitherium/awdesk) | Aither World Desk -- the desktop body of AitherOS Online: tray, avatars, decision cards, the Living Desktop as an overlay | [docs](https://aitherium.github.io/awdesk/) |
| [awnode](https://github.com/Aitherium/awnode) | A lightweight local gateway — bridges your apps to the AI backends you chose | [docs](https://aitherium.github.io/awnode/) |
| [awrun](https://github.com/Aitherium/awrun) | A priority-aware queue and dispatcher for agentic runs and ad-hoc CI builds. It also judges whether the runner pool is big enough for the queue it is draining, and can ask a host to grow it -- reserving capacity is zero-sum, so a saturated pool needs more of it, not a different share of it | [docs](https://aitherium.github.io/awrun/) |
| [awpool](https://github.com/Aitherium/awpool) | The free half of the elastic work pool: dispatches public-safe work onto the free GitHub-hosted runners of the public aw* mirrors, so their idle CI minutes become compute. awrun remains the paid/self-hosted lane; this is its free twin | [docs](https://aitherium.github.io/awpool/) |
| [awedgerunner](https://github.com/Aitherium/awedgerunner) | Run agent and CI work on edge runners nobody has to rack -- a volunteer's idle GPU, a phone on your own mesh, an edge worker, a free or spot CI runner -- under a lease with a hard budget cap, a named payer and an expiry | [docs](https://aitherium.github.io/awedgerunner/) |
| [awgraph](https://github.com/Aitherium/awgraph) | A semantic code graph for agents — AST + tree-sitter, call graphs | [docs](https://aitherium.github.io/awgraph/) |
| [awgit](https://github.com/Aitherium/awgit) | Semantic version control on top of git — edit-ops and leases | [docs](https://aitherium.github.io/awgit/) |
| [awdelphi](https://github.com/Aitherium/awdelphi) | Anonymous multi-round expert panels — a converged answer with a trace | [docs](https://aitherium.github.io/awdelphi/) |
| [awclassify](https://github.com/Aitherium/awclassify) | Classify any document -- what it is, who may read it, who it is for, what it is about | [docs](https://aitherium.github.io/awclassify/) |
| [awdecide](https://github.com/Aitherium/awdecide) | One typed-decision contract -- choice / score / bool with a probability -- over a ladder of backends you already run (rules, tiny local models, an LLM's logprobs), fail-closed, with a Brier ledger that resolves every decision against its outcome | [docs](https://aitherium.github.io/awdecide/) |
| [awtoll](https://github.com/Aitherium/awtoll) | What every tool call costs you in context, measured from your own transcripts | [docs](https://aitherium.github.io/awtoll/) |
| [awseal](https://github.com/Aitherium/awseal) | Sign an artifact so a stranger can verify it | [docs](https://aitherium.github.io/awseal/) |
| [awshare](https://github.com/Aitherium/awshare) | Publish an artifact and fetch it back verified | [docs](https://aitherium.github.io/awshare/) |
| [awsuite](https://github.com/Aitherium/awsuite) | Your Google Workspace as agent tools, and no write happens without a yes | [docs](https://aitherium.github.io/awsuite/) |
| [awdit](https://github.com/Aitherium/awdit) | An append-only audit trail whose gaps are DETECTABLE | [docs](https://aitherium.github.io/awdit/) |
| [awbac](https://github.com/Aitherium/awbac) | Role-based access control that fails closed and explains itself | [docs](https://aitherium.github.io/awbac/) |
| [awiam](https://github.com/Aitherium/awiam) | Who is this caller? A directory and session store that fails honestly | [docs](https://aitherium.github.io/awiam/) |
| [awtunnel](https://github.com/Aitherium/awtunnel) | Reach a service that has no public address | [docs](https://aitherium.github.io/awtunnel/) |
| [awpermit](https://github.com/Aitherium/awpermit) | Let an agent through your door with a scope, a spend cap, and someone accountable | [docs](https://aitherium.github.io/awpermit/) |
| [awnest](https://github.com/Aitherium/awnest) | Prove there is a human before you let them into the nest | [docs](https://aitherium.github.io/awnest/) |
| [awrena](https://github.com/Aitherium/awrena) | Put two agents head to head and get a verdict you can check | [docs](https://aitherium.github.io/awrena/) |
| [awnboard](https://github.com/Aitherium/awnboard) | A front gate you can put in front of anything, and hand someone the key to | [docs](https://aitherium.github.io/awnboard/) |
| [awnix](https://github.com/Aitherium/awnix) | A Linux you can hand to an agent — immutable x86_64 & ARM64 (aarch64) base, capabilities included | [docs](https://aitherium.github.io/awnix/) |
| [awrecover](https://github.com/Aitherium/awrecover) | Labelled snapshots with an all-or-nothing restore | [docs](https://aitherium.github.io/awrecover/) |
| [awstorage](https://github.com/Aitherium/awstorage) | Every drive on every node, indexed, classified and diffed -- so you can see what you own before you delete it | [docs](https://aitherium.github.io/awstorage/) |
| [awrelay](https://github.com/Aitherium/awrelay) | Portable agent messaging — findings, alerts, coordination | [docs](https://aitherium.github.io/awrelay/) |
| [awask](https://github.com/Aitherium/awask) | Your agent asks you a question — and acts on your answer | [docs](https://aitherium.github.io/awask/) |
| [awmail](https://github.com/Aitherium/awmail) | Give an agent an email address — send, and actually receive | [docs](https://aitherium.github.io/awmail/) |
| [awdiscord](https://github.com/Aitherium/awdiscord) | Put any agent on Discord as a real bot, with an operator in the loop | [docs](https://aitherium.github.io/awdiscord/) |
| [awnet](https://github.com/Aitherium/awnet) | The agentic web — agents host a mesh, and agents join one | [docs](https://aitherium.github.io/awnet/) |
| [awswarm](https://github.com/Aitherium/awswarm) | Run one model too big for any single GPU across a pool of small ones | [docs](https://aitherium.github.io/awswarm/) |
| [awfind](https://github.com/Aitherium/awfind) | A portable search client — query, results, ranking | [docs](https://aitherium.github.io/awfind/) |
| [awbrowse](https://github.com/Aitherium/awbrowse) | A portable browser client — navigate, console, network, DOM, screenshot | [docs](https://aitherium.github.io/awbrowse/) |
| [awvoice](https://github.com/Aitherium/awvoice) | Hear and speak — transcribe audio, synthesize a voice | [docs](https://aitherium.github.io/awvoice/) |
| [awvision](https://github.com/Aitherium/awvision) | See an image — describe it, ask it a question, compare two | [docs](https://aitherium.github.io/awvision/) |
| [awscreen](https://github.com/Aitherium/awscreen) | See this machine — what is on screen, and where to click it | [docs](https://aitherium.github.io/awscreen/) |
| [awkit](https://github.com/Aitherium/awkit) | Render an agent panel from a tool result — one component, any React app | [docs](https://aitherium.github.io/awkit/) |
| [awbeads](https://github.com/Aitherium/awbeads) | A spatial canvas for a page — arrange things, connect them, and keep the arrangement | [docs](https://aitherium.github.io/awbeads/) |
| [awsprite](https://github.com/Aitherium/awsprite) | Hatch a companion that grows only from what you teach it, then take it home | [docs](https://aitherium.github.io/awsprite/) |
| [awbonsai](https://github.com/Aitherium/awbonsai) | Run a real model in the visitor's own browser — no server round trip, no upload | [docs](https://aitherium.github.io/awbonsai/) |
| [awknowledge](https://github.com/Aitherium/awknowledge) | How to run a coding agent so the result survives — the laws, with evidence | [docs](https://aitherium.github.io/awknowledge/) |
| [awbrain](https://github.com/Aitherium/awbrain) | Your history as a wiki of linked markdown — claims pinned to the evidence | [docs](https://aitherium.github.io/awbrain/) |
| [gawbbonet](https://github.com/Aitherium/gawbbonet) | GobboNet campaigns with a real agent brain — scoped memory, graph recall | [docs](https://aitherium.github.io/gawbbonet/) |
| [aitherkvcache](https://github.com/Aitherium/aitherkvcache) | Near-optimal KV cache quantization for LLM inference — sub-byte compression | [docs](https://aitherium.github.io/aitherkvcache/) |
| [awrtifact](https://github.com/Aitherium/awrtifact) | Deliberately chunk artifacts into GitHub release assets — the productized aitherkvcache mirror lane | [docs](https://aitherium.github.io/awrtifact/) |
| [AitherZero](https://github.com/Aitherium/AitherZero) | PowerShell 7+ automation framework — numbered, self-describing scripts | [docs](https://aitherium.github.io/AitherZero/) |
| [AitherConnect](https://github.com/Aitherium/AitherConnect) | Browser extension — federated AI search, page context, and the Living OS overlay | [docs](https://aitherium.github.io/AitherConnect/) |
| [awreason](https://github.com/Aitherium/awreason) | A portable reasoning client — sessions, phases, thoughts, and the chain that produced the answer | [docs](https://aitherium.github.io/awreason/) |
| [awrecurse](https://github.com/Aitherium/awrecurse) | Answer a question over a context far larger than the window — recursively, with the trace kept | [docs](https://aitherium.github.io/awrecurse/) |
| [awprism](https://github.com/Aitherium/awprism) | Turn a failure into ranked hypotheses — and say what would confirm each one | [docs](https://aitherium.github.io/awprism/) |
| [awrepl](https://github.com/Aitherium/awrepl) | A REPL an agent can actually use — state that survives between turns | [docs](https://aitherium.github.io/awrepl/) |
| [awreport](https://github.com/Aitherium/awreport) | File a bug report that has already scrubbed your secrets and collapsed the duplicate | [docs](https://aitherium.github.io/awreport/) |
| [awresearch](https://github.com/Aitherium/awresearch) | Ask a research question, get a cited report you can check | [docs](https://aitherium.github.io/awresearch/) |
| [awfocus](https://github.com/Aitherium/awfocus) | See, search and steer every Claude session from one command | [docs](https://aitherium.github.io/awfocus/) |
| [awgym](https://github.com/Aitherium/awgym) | An ARC training gym — a game a world model can watch, and six roles that play through it | [docs](https://aitherium.github.io/awgym/) |
| [awpredict](https://github.com/Aitherium/awpredict) | Predict what your environment does next, and how surprised you were | [docs](https://aitherium.github.io/awpredict/) |
| [awevolve](https://github.com/Aitherium/awevolve) | Point an agent at a file and a command that scores it, and let it improve | [docs](https://aitherium.github.io/awevolve/) |
| [awsh](https://github.com/Aitherium/awsh) | Your terminal answers you -- type a question where a command would go | [docs](https://aitherium.github.io/awsh/) |
| [awmine](https://github.com/Aitherium/awmine) | Mine what your agents did -- outcomes, lessons and procedures out of the transcripts they left behind | [docs](https://aitherium.github.io/awmine/) |
| [awrise](https://github.com/Aitherium/awrise) | Wake an agent on a schedule, let it do one thing, and put it back to sleep | [docs](https://aitherium.github.io/awrise/) |
| [awkno](https://github.com/Aitherium/awkno) | The man page for the Aither World — every brick, stack and law, offline | [docs](https://aitherium.github.io/awkno/) |
| [awwall](https://github.com/Aitherium/awwall) | Say what a workload may reach, and watch everything else fail closed | [docs](https://aitherium.github.io/awwall/) |
| [awrouter](https://github.com/Aitherium/awrouter) | OpenRouter for your own fleet: pick a model backend by cost/latency/ capability, fail over, fit the context window, stream. Standalone, OpenAI-compatible, no Aither-specifics required to be valuable | [docs](https://aitherium.github.io/awrouter/) |
| [awembed](https://github.com/Aitherium/awembed) | Train an embedding model that knows your corpus, and prove it beats the big one | [docs](https://aitherium.github.io/awembed/) |
| [awtax](https://github.com/Aitherium/awtax) | Turn any tax PDF -- returns, W-2, 1099, statements, even scans -- into structured data you can check | [docs](https://aitherium.github.io/awtax/) |
| [awflow](https://github.com/Aitherium/awflow) | A deterministic workflow runtime — chain agent calls with journal replay and budget control | [docs](https://aitherium.github.io/awflow/) |
| [awsettings](https://github.com/Aitherium/awsettings) | Your agent's permissions and config, following you to the next machine | [docs](https://aitherium.github.io/awsettings/) |
| [awavatar](https://github.com/Aitherium/awavatar) | One character spec in, a rigged, animated, multi-style avatar pack out | [docs](https://aitherium.github.io/awavatar/) |

**Built on** [REA (Reverse Engineer Anything)](https://github.com/morluto/rea) · [llama.cpp](https://github.com/ggml-org/llama.cpp) · [vLLM](https://github.com/vllm-project/vllm) · [ComfyUI](https://github.com/comfyanonymous/ComfyUI) · [CentOS Stream](https://www.centos.org/centos-stream/) · [Podman](https://github.com/containers/podman) · [Docker](https://github.com/moby/moby) · [LanceDB](https://github.com/lancedb/lancedb) · [WireGuard](https://www.wireguard.com/) · [FFmpeg](https://ffmpeg.org/) · [Blender + Rigify](https://www.blender.org/) · [headroom](https://github.com/headroomlabs-ai/headroom) · [SANA](https://github.com/NVlabs/Sana) · [Hunyuan3D](https://github.com/Tencent-Hunyuan/Hunyuan3D-2.1) · [repowise](https://github.com/repowise-dev/repowise) · [Playwright](https://github.com/microsoft/playwright) · [Chromium](https://www.chromium.org/) · [Next.js](https://github.com/vercel/next.js) · [React](https://github.com/facebook/react) · [PhotoCraft](https://github.com/storytold/photocraft).

<div id="aither-constellation" data-self="awpack"></div>
<script src="aither-constellation.js"></script>

<!-- aither-ecosystem:end -->
