"""Contract §5 owner-infrastructure leak guard across the entire awpack repository (AWPACK-02)."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".ruff_cache", "dist", "build", ".venv", "venv"}
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".tar", ".gz", ".zip"}

FORBIDDEN_PATTERNS = [
    re.compile(r"192\.168\.0\.33"),
    re.compile(r"192\.168\.1\.112"),
    re.compile(r"192\.168\.1\.121"),
    re.compile(r"100\.64\.0\.\d+"),
    re.compile(r"\bspark\.local\b", re.IGNORECASE),
    re.compile(r"\bdgx[-_]spark\b", re.IGNORECASE),
    re.compile(r"DGX Spark"),
    re.compile(r"\bgarg-jason\b", re.IGNORECASE),
    re.compile(r"\bgarg0\b", re.IGNORECASE),
    re.compile(r"\btnt_garg\b", re.IGNORECASE),
    re.compile(r"\bwzns\b", re.IGNORECASE),
    re.compile(r"\bawnix0\b", re.IGNORECASE),
    re.compile(r"\bdesktop-wsl\b", re.IGNORECASE),
    re.compile(r"\boptiplex\b", re.IGNORECASE),
    re.compile(r"AitherOS-Fresh"),
    re.compile(r"AitherOS-Data"),
    re.compile(r"/mnt/c/"),
    re.compile(r"/var/mnt/c/"),
    re.compile(r"/app/AitherOS/"),
    re.compile(r"/opt/aither-core-remediation"),
    re.compile(r"/root/\.gemini"),
    re.compile(r"D:\\aitheros-ui", re.IGNORECASE),
    re.compile(r"C:\\AitherOS", re.IGNORECASE),
    re.compile(r"aither_secret\.py"),
    re.compile(r"\blocal_5090\b", re.IGNORECASE),
    re.compile(r"\bawzeal_5090\b", re.IGNORECASE),
    re.compile(r"Local 5090"),
    re.compile(r"shadowbroker\.aitherium\.com", re.IGNORECASE),
]


def test_zero_owner_infrastructure_leaks_across_awpack_repo() -> None:
    self_path = Path(__file__).resolve()
    violations: list[str] = []
    for path in REPO_ROOT.rglob("*"):
        if path.is_dir() or any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts):
            continue
        if path.resolve() == self_path:
            continue
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for pat in FORBIDDEN_PATTERNS:
            if pat.search(text):
                violations.append(f"{path.relative_to(REPO_ROOT)} matched {pat.pattern}")
    assert violations == [], f"Contract §5 owner-infra leaks found: {violations}"
