# deep-research

Multi-engine keyless web research and cited report writing (`dr_*` tools) for `awdk` agents, with optional local AitherOS Fusion QA synthesis and clean offline fallback.

## What this pack provides

- Keyless web sweeps (`web_search`, `fetch_url`, `mirror_website`)
- Citable findings store and knowledge graph (`save_finding`, `recall`, `knowledge_graph`)
- Cited report generation (`generate_markdown`, `generate_pdf`, `generate_docx`, `deep_research`)

## Install & Use

The runtime implementation ships with `awdk`:

```bash
pip install "awdk[memory]"
adk pack show deep-research
adk chat --pack deep_research
```

## Licence

`proprietary` (`tier: pro`; see `pack.yaml` for details).
