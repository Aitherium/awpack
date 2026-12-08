# Changelog

All notable changes to `awpack` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

### Added
- `--version` / `-V` CLI flag printing `awpack 1.0.0`.
- Cross-platform GitHub Actions CI workflow (`.github/workflows/ci.yml`) testing Python 3.10 & 3.12 on `ubuntu-latest`, Python 3.12 on `windows-latest`, and sdist/wheel build + isolated wheel smoke test.
- Expanded test suite covering CLI subcommands (`list`, `search`, `show`, `install`, `verify`, `remove`, `apply`, `--version`, `--self-test`, `--list-verbs`), manifest parsing & SHA-256 content integrity verification, runtime version specifier evaluation, provenance enforcement, pack validation rules (`AWP001`–`AWP005`), and error paths.

### Fixed
- Standalone checkout compatibility in `tests/test_smb_packs.py` (resolved `PACKS_DIR` relative to repo root and added standalone Decision Card schema validation when `adk` is not installed).

## [0.1.0] - 2026-04-01

### Added
- Initial `awpack` CLI (`list`, `search`, `show`, `install`, `verify`, `remove`, `apply`, `--self-test`, `--list-verbs`).
- First-party pack shelf bundled inside the wheel (`awpack/packs/**`) with provenance enforcement (`first-party` vs `community` with `--allow-community`).
- Atomic install/replace with `.awpack-install.json` SHA-256 content integrity records verified by `awpack verify`.
- Zero-dependency fallback YAML manifest parser and `tools/check_packs.py` (`AWP001`–`AWP005`).
