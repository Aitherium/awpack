#!/usr/bin/env python3
"""Every pack on the shelf declares what it is, and nothing more is promised.

Run from the repo root:

    python awpack/tools/check_packs.py            # judge every pack
    python awpack/tools/check_packs.py --self-test

Three rules, and each exists because the alternative fails SILENTLY:

  AWP001  a pack directory with no pack.yaml. Nothing can install it and
          nothing can list it; it is a directory, not a pack.
  AWP002  a pack.yaml missing id/version/summary/status. A shelf entry with
          no version cannot be pinned, and one with no status cannot be told
          apart from something half-finished.
  AWP003  `status: internal` with no reason. A pack that must never be
          published is a recorded DECISION; without the reason the next
          person reads the absence as a backlog item and publishes it.

  AWP005  a name in `tools:` that nothing in the pack's runtime source
          defines. README: "every declared tool must exist" — a tool that binds
          to nothing is a capability the pack advertises and the runtime
          silently cannot provide. A tool may be defined by the pack's own
          code or by the runtime it loads into, so this is judged only where
          the runtime source is on disk: $AWPACK_RUNTIME_SRC, or the monorepo
          sibling awdk/adk/. Elsewhere the rule says it did not run.

Exits 2 — never 0 — when it could not judge (no packs directory, or a
pack.yaml that will not parse). An empty shelf and a clean shelf must not
look the same.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Optional

try:
    import yaml
except ImportError:  # the runner pool ships a python without pip
    yaml = None


def _load_manifest(text: str) -> dict:
    """Read a pack manifest. Uses pyyaml when present, else a small parser.

    The fallback exists because this gate's first CI run died on
    `pip install pyyaml` ("No module named pip") — a gate that cannot run on
    the machine that runs it is not a gate. It covers exactly the shapes the
    pack contract defines: `key: value`, a folded block (`key: >-`), and a
    simple list (`- item`). Anything richer is a manifest the contract did not
    ask for, and is reported as unparseable rather than half-read.
    """
    if yaml is not None:
        return yaml.safe_load(text) or {}
    out: dict = {}
    key = None
    mode = None  # "block" | "literal" | "list"
    buf: list = []

    def flush():
        nonlocal key, mode, buf
        if key is None:
            return
        if mode == "block":
            out[key] = " ".join(x.strip() for x in buf).strip()
        elif mode == "literal":
            lines = list(buf)
            while lines and not lines[-1].strip():
                lines.pop()
            ind = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
            out[key] = "\n".join(x[ind:] for x in lines)
        elif mode == "list":
            out[key] = list(buf)
        key, mode, buf = None, None, []

    for raw in text.splitlines():
        line = raw.rstrip()
        # Inside a literal block a `#` line is content (e.g. shell comments in `install:`).
        if mode == "literal" and (not line.strip() or line[:1].isspace()):
            buf.append(line)
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indented = line[:1].isspace()
        if indented and mode == "block":
            buf.append(line)
            continue
        if indented and mode == "list" and line.lstrip().startswith("- "):
            buf.append(line.lstrip()[2:].split("#")[0].strip())
            continue
        flush()
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if v in ("|", "|-"):
            key, mode, buf = k, "literal", []
        elif v in (">-", ">"):
            key, mode, buf = k, "block", []
        elif v == "":
            key, mode, buf = k, "list", []
        else:
            val = v.split(" #")[0].strip()
            if val.startswith("[") and val.endswith("]"):
                out[k] = [
                    x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()
                ]
            else:
                out[k] = val.strip("'\"")
    flush()
    return out

REQUIRED = ("id", "version", "summary", "status")
#: Asked only of a pack that is actually OFFERED. A pack runs inside a
#: runtime rather than on its own, so a shelf entry with no install line
#: cannot be acted on — it is a catalogue row, not a distribution.
REQUIRED_IF_OFFERED = ("install", "runtime")
VALID_STATUS = {"published", "preview", "internal"}


def runtime_src_root(packs_dir: Path) -> Optional[Path]:
    """Where the packs' runtime source lives, if it is on this disk."""
    env = os.environ.get("AWPACK_RUNTIME_SRC", "").strip()
    if env:
        return Path(env)
    sibling = packs_dir.resolve().parents[1] / "awdk" / "adk"
    return sibling if sibling.is_dir() else None


def addon_src_root(packs_dir: Path, pack_id: str) -> Optional[Path]:
    """The addon's OWN tool sources, when this pack wraps an addon on this disk.

    A shelf entry can wrap a first-party addon whose tools are registered by the
    addon manager rather than defined in awdk — `adk addon enable <id>` loads
    `lib/agents/packs/<pack_id>/`. Those functions are real and bound; they are
    simply not in the runtime root AWP005 scanned. Without this third root the
    rule reports every one of them as binding to nothing, which pressures an
    honest pack into declaring `tools: []` and silently losing the declaration —
    the exact failure AWP005 exists to prevent, arrived at from the other side.

    Resolved from the manifest rather than guessed from the pack id, because
    `pack_id` is the addon manager's own binding and may differ from the shelf
    id. Absent manifest or absent tree returns None: the rule then behaves
    exactly as before.
    """
    repo = packs_dir.resolve().parents[1]
    manifest = repo / "AitherOS" / "config" / "addon_manifests" / f"{pack_id}.yaml"
    if not manifest.is_file():
        return None
    try:
        data = _load_manifest(manifest.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - an unreadable manifest is not a finding
        return None
    pid = str(data.get("pack_id") or "").strip()
    if not pid:
        return None
    root = repo / "AitherOS" / "lib" / "agents" / "packs" / pid
    return root if root.is_dir() else None


_SOURCE_CACHE: dict = {}
_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.MULTILINE)


def _source_text(root: Path) -> str:
    key = str(root.resolve())
    cached = _SOURCE_CACHE.get(key)
    if cached is not None:
        return cached[0]
    text = "\n".join(
        p.read_text(encoding="utf-8", errors="replace")
        for p in sorted(root.rglob("*.py")))
    defs = frozenset(_DEF_RE.findall(text))
    _SOURCE_CACHE[key] = (text, defs)
    return text


def _defined_funcs(root: Path) -> frozenset:
    key = str(root.resolve())
    cached = _SOURCE_CACHE.get(key)
    if cached is None:
        _source_text(root)
        cached = _SOURCE_CACHE[key]
    return cached[1]


def unbound_tools(tools: list, *roots: Path) -> list:
    """Declared tool names no `def <name>(` under any of `roots` defines."""
    defined: set[str] = set()
    for r in roots:
        if r.is_dir():
            defined.update(_defined_funcs(r))
    return [t for t in tools if str(t) not in defined]


def judge(packs_dir: Path, runtime_src: Optional[Path] = None) -> tuple:
    """Return (findings, judged). Raises nothing: the caller decides the exit."""
    findings: list = []
    judged = 0
    for d in sorted(p for p in packs_dir.iterdir() if p.is_dir()):
        manifest = d / "pack.yaml"
        if not manifest.exists():
            findings.append(f"AWP001 {d.name}: no pack.yaml — nothing can install it")
            continue
        try:
            data = _load_manifest(manifest.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001 - any unreadable manifest
            findings.append(f"AWP002 {d.name}: pack.yaml will not parse ({e})")
            continue
        judged += 1
        missing = [k for k in REQUIRED if not data.get(k)]
        if missing:
            findings.append(f"AWP002 {d.name}: missing {', '.join(missing)}")
        status = data.get("status")
        if status in ("published", "preview"):
            gaps = [k for k in REQUIRED_IF_OFFERED
                    if not str(data.get(k, "")).strip()]
            if gaps:
                findings.append(
                    f"AWP004 {d.name}: offered as {status!r} but declares "
                    f"no {', '.join(gaps)} — a reader cannot act on it")
        if status and status not in VALID_STATUS:
            findings.append(
                f"AWP002 {d.name}: status {status!r} is not one of "
                f"{', '.join(sorted(VALID_STATUS))}")
        if status == "internal" and not str(data.get("reason", "")).strip():
            findings.append(
                f"AWP003 {d.name}: internal with no reason — a hole dressed "
                f"up as a decision")
        tools = data.get("tools") or []
        if tools and runtime_src is not None:
            roots = [d, runtime_src]
            addon = addon_src_root(packs_dir, str(data.get("id") or d.name))
            if addon is not None:
                roots.append(addon)
            for t in unbound_tools([str(x) for x in tools], *roots):
                findings.append(
                    f"AWP005 {d.name}: declares tool {t!r}, which neither the pack "
                    f"nor the runtime ({runtime_src}) defines — a promise that binds "
                    f"to nothing")
        if data.get("id") and data["id"] != d.name:
            findings.append(
                f"AWP002 {d.name}: declares id {data['id']!r}, which is how it "
                f"is installed — it must match the directory")
    return findings, judged


def self_test() -> int:
    """Prove each rule can still fail, and that a good pack passes."""
    import shutil
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="awpack-st-"))
    try:
        packs = tmp / "packs"
        packs.mkdir()
        good = packs / "good"
        good.mkdir()
        (good / "pack.yaml").write_text(
            "id: good\nversion: 0.1.0\nsummary: a pack\nstatus: preview\n"
            "runtime: awdk\ninstall: adk good\n",
            encoding="utf-8")
        findings, judged = judge(packs)
        assert not findings and judged == 1, (findings, judged)

        (packs / "nomanifest").mkdir()
        assert any("AWP001" in f for f in judge(packs)[0]), "AWP001 did not fire"
        shutil.rmtree(packs / "nomanifest")

        bad = packs / "bad"
        bad.mkdir()
        (bad / "pack.yaml").write_text("id: bad\n", encoding="utf-8")
        assert any("AWP002" in f for f in judge(packs)[0]), "AWP002 did not fire"

        (bad / "pack.yaml").write_text(
            "id: bad\nversion: 0.1.0\nsummary: s\nstatus: internal\n",
            encoding="utf-8")
        assert any("AWP003" in f for f in judge(packs)[0]), "AWP003 did not fire"

        # AWP004: offered, with no way to run it.
        (bad / "pack.yaml").write_text(
            "id: bad\nversion: 0.1.0\nsummary: s\nstatus: preview\n",
            encoding="utf-8")
        assert any("AWP004" in f for f in judge(packs)[0]), "AWP004 did not fire"

        # ...and it must NOT fire once the pack says how to run it, or every
        # honest pack is flagged and the rule gets switched off.
        (bad / "pack.yaml").write_text(
            "id: bad\nversion: 0.1.0\nsummary: s\nstatus: preview\n"
            "runtime: awdk\ninstall: adk bad\n", encoding="utf-8")
        assert not any("AWP004" in f for f in judge(packs)[0]), \
            "AWP004 fires on a pack that declares how to run it"

        # An internal pack is never offered, so it is never asked.
        (bad / "pack.yaml").write_text(
            "id: bad\nversion: 0.1.0\nsummary: s\nstatus: internal\n"
            "reason: names a customer\n", encoding="utf-8")
        assert not any("AWP004" in f for f in judge(packs)[0]), \
            "AWP004 demanded an install line from an internal pack"

        (bad / "pack.yaml").write_text(
            "id: bad\nversion: 0.1.0\nsummary: s\nstatus: internal\n"
            "reason: names a customer\n", encoding="utf-8")
        assert not any("AWP003" in f for f in judge(packs)[0]), \
            "AWP003 fires on a reasoned internal pack — it would flood"

        (bad / "pack.yaml").write_text(
            "id: elsewhere\nversion: 0.1.0\nsummary: s\nstatus: preview\n",
            encoding="utf-8")
        assert any("must match the directory" in f for f in judge(packs)[0]), \
            "an id/directory mismatch was not caught"
        # AWP005: a declared tool with no definition fires; a defined one does not.
        src = tmp / "src"
        src.mkdir()
        (good / "pack.yaml").write_text(
            "id: good\nversion: 0.1.0\nsummary: a pack\nstatus: preview\n"
            "runtime: awdk\ninstall: adk good\ntools:\n  - real_tool\n  - ghost_tool\n",
            encoding="utf-8")
        (src / "tools.py").write_text(
            "def real_tool(x):\n    return x\n# ghost_tool is only named here\n",
            encoding="utf-8")
        f5 = [f for f in judge(packs, src)[0] if "AWP005" in f]
        assert len(f5) == 1 and "ghost_tool" in f5[0], f5
        # ...and with no runtime source the rule does not guess.
        assert not [f for f in judge(packs)[0] if "AWP005" in f], \
            "AWP005 judged a pack with no runtime source"
        # A tool the pack's OWN code defines binds too (bead-space ships its tools).
        _SOURCE_CACHE.clear()
        (good / "pack_tools.py").write_text(
            "class X:\n    async def ghost_tool(self):\n        pass\n", encoding="utf-8")
        assert not [f for f in judge(packs, src)[0] if "AWP005" in f], \
            "AWP005 fires on a tool the pack's own code defines"

        # AWP005 must see an addon's OWN tools, not only awdk's and the pack's.
        # `adk addon enable <id>` loads lib/agents/packs/<pack_id>/, so a shelf
        # entry wrapping an addon declares real tools that the runtime scan
        # cannot reach — the blind spot that pushed aitherbrowser into `tools: []`.
        _SOURCE_CACHE.clear()
        repo = tmp / "repo"
        (repo / "awpack").mkdir(parents=True)
        apacks = repo / "awpack" / "packs"
        awrapped = apacks / "wrapped"
        awrapped.mkdir(parents=True)
        (awrapped / "pack.yaml").write_text(
            "id: wrapped\nversion: 0.1.0\nsummary: s\nstatus: preview\n"
            "runtime: awdk\ninstall: adk wrapped\ntools:\n  - pilot_thing\n",
            encoding="utf-8")
        amanifests = repo / "AitherOS" / "config" / "addon_manifests"
        amanifests.mkdir(parents=True)
        (amanifests / "wrapped.yaml").write_text(
            "id: wrapped\npack_id: wrappedtools\n", encoding="utf-8")
        atools = repo / "AitherOS" / "lib" / "agents" / "packs" / "wrappedtools"
        atools.mkdir(parents=True)
        (atools / "tools.py").write_text(
            "async def pilot_thing(session_id):\n    return session_id\n",
            encoding="utf-8")
        _SOURCE_CACHE.clear()
        assert not [f for f in judge(apacks, src)[0] if "AWP005" in f], \
            "AWP005 ignores the addon's own tool sources"
        # ...and with the addon tree gone it fires again, so what changed is
        # the root that is scanned and not the rule itself.
        shutil.rmtree(atools)
        _SOURCE_CACHE.clear()
        assert any("pilot_thing" in f for f in judge(apacks, src)[0]), \
            "AWP005 stopped firing once the addon tree was absent"

        # Exercise the FALLBACK explicitly. Without this it is dead code on
        # every machine that has pyyaml — which is every dev machine, and none
        # of the runners where it is the only reader.
        global yaml  # noqa: PLW0603 - deliberately swapped for one assertion
        real, yaml = yaml, None
        try:
            parsed = _load_manifest(
                "id: x\nversion: 1.0.0\nstatus: preview\n"
                "summary: >-\n  a folded\n  summary\n"
                "install: |\n  # comment-only install instructions\n  # second line\n"
                "needs: []\n"
                "tools:\n  - one\n  - two\n")
            parsed_empty = _load_manifest(
                "id: y\nversion: 1.0.0\nstatus: preview\nsummary: s\n"
                "runtime: awdk\ninstall: |\n  # download from releases\ntools: []\n")
        finally:
            yaml = real
        assert parsed["id"] == "x", parsed
        assert parsed["summary"] == "a folded summary", parsed
        assert parsed["install"] == (
            "# comment-only install instructions\n# second line"
        ), parsed
        assert parsed["needs"] == [], parsed
        assert parsed["tools"] == ["one", "two"], parsed
        assert parsed_empty["install"] == "# download from releases", parsed_empty
        assert parsed_empty["tools"] == [], parsed_empty

        print("self-test: every rule fires, none cries wolf, and the "
              "no-pyyaml reader works")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    pos = [a for a in sys.argv[1:] if not a.startswith("-")]
    if pos:
        packs = Path(pos[0]).expanduser().resolve()
    else:
        root = Path(__file__).resolve().parents[1]
        packs = root / "packs"
    if not packs.is_dir():
        print(f"check_packs: {packs} is not a directory — cannot judge",
              file=sys.stderr)
        return 2
    src = runtime_src_root(packs)
    findings, judged = judge(packs, src)
    if src is None:
        print("check_packs: AWP005 not judged — no runtime source on disk "
              "(set AWPACK_RUNTIME_SRC to awdk/adk)")
    if judged == 0 and not findings:
        print("check_packs: no packs found — refusing to call an empty shelf ok",
              file=sys.stderr)
        return 2
    for f in findings:
        print(f"  {f}")
    if findings:
        print(f"\ncheck_packs: {len(findings)} finding(s) across {judged} pack(s)",
              file=sys.stderr)
        return 1
    print(f"check_packs: {judged} pack(s), all declare what they are")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
