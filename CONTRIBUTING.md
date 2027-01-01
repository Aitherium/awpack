# Contributing to awpack

**awpack** — first-party agent packs and shelf tooling for the Aither World — is
published from the AitherOS monorepo. Issues and pull requests are welcome.

## Setup & verification

```bash
pip install -e ".[yaml]"
python tools/check_packs.py
python -m pytest tests/ -q
```

## Before you open a pull request

1. **Validate the shelf** (`python tools/check_packs.py`) and run the test suite
   (`pytest tests/ -q`).
2. **Declare an accurate licence on every pack** — each pack's `pack.yaml` must
   honestly declare its licence (`licence:`), and `awpack` itself carries
   `LicenseRef-MITNC-1.0` in `pyproject.toml` and `LICENSE`.
3. **Keep version metadata in lockstep** — `pyproject.toml` (`[project].version`)
   and `awpack/__init__.py` (`__version__`) must agree.

## License

Contributions to `awpack` itself are licensed under the **MIT + NO CLAUDE
License (MITNC-1.0)** (`LicenseRef-MITNC-1.0`). See [`LICENSE`](LICENSE) for
full terms. Individual packs under `packs/` carry their own declared licences.
