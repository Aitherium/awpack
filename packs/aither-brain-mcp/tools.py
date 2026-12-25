"""Standalone local-first SQLite FTS5 knowledge tools (`aither-brain-mcp`)."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import socket
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

DEFAULT_EXTENSIONS = (".md", ".txt", ".yaml", ".yml", ".json", ".py", ".toml")
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", ".pytest_cache", "dist", "build"}
_SECRET_NAME_RE = re.compile(
    r"(?:^\.env(?:\.|$)|provider_keys\.json$|\.pem$|\.key$|\.p12$|\.pfx$|secret|credential)",
    re.IGNORECASE,
)


def _resolve_db(db_path: str = "") -> Path:
    path = (
        Path(db_path).expanduser()
        if (db_path or "").strip()
        else Path.home() / ".aither" / "brain" / "local_brain.db"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path.parent, exc)
    return path


def _connect_db(path: Path) -> tuple[sqlite3.Connection, bool]:
    conn = sqlite3.connect(str(path))
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS brain_docs (
            path TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            indexed_at TEXT NOT NULL
        )
        """
    )
    has_fts = False
    try:
        conn.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS brain_fts
            USING fts5(path UNINDEXED, title, content)
            """
        )
        has_fts = True
    except sqlite3.OperationalError as exc:
        logger.debug("SQLite FTS5 unavailable, using LIKE fallback: %s", exc)
    conn.commit()
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped for %s: %s", path, exc)
    return conn, has_fts


def _port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def brain_index_dir(
    source_dir: str,
    db_path: str = "",
    extensions: Optional[list[str]] = None,
    max_files: int = 500,
) -> dict[str, Any]:
    """Incrementally index local text/markdown/code files into SQLite FTS5 (skips secret files)."""
    root = Path(source_dir).expanduser()
    if not root.is_dir():
        return {"ok": False, "error": f"Directory not found: {root}"}
    exts = {
        e.lower() if e.startswith(".") else f".{e.lower()}"
        for e in (extensions or list(DEFAULT_EXTENSIONS))
    }
    cap = max(1, min(int(max_files), 5000))
    db_file = _resolve_db(db_path)
    conn, has_fts = _connect_db(db_file)
    indexed = 0
    unchanged = 0
    skipped_secrets = 0
    now = datetime.now(timezone.utc).isoformat()
    try:
        seen = 0
        for walk_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            for fname in sorted(files):
                if seen >= cap:
                    break
                if _SECRET_NAME_RE.search(fname):
                    skipped_secrets += 1
                    continue
                fpath = Path(walk_root) / fname
                if fpath.is_symlink() or fpath.suffix.lower() not in exts:
                    continue
                try:
                    raw_bytes = fpath.read_bytes()
                except OSError as exc:
                    logger.debug("Unreadable file %s: %s", fpath, exc)
                    continue
                if len(raw_bytes) > 512_000:
                    continue
                seen += 1
                digest = hashlib.sha256(raw_bytes).hexdigest()
                key = str(fpath.resolve())
                row = conn.execute(
                    "SELECT sha256 FROM brain_docs WHERE path = ?",
                    (key,),
                ).fetchone()
                if row and row[0] == digest:
                    unchanged += 1
                    continue
                text = raw_bytes.decode("utf-8", errors="replace")
                title = fname
                for line in text.splitlines()[:10]:
                    s = line.strip()
                    if s.startswith("# "):
                        title = s[2:].strip()[:120]
                        break
                conn.execute(
                    """
                    INSERT INTO brain_docs(path, sha256, title, content, size_bytes, indexed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(path) DO UPDATE SET
                        sha256=excluded.sha256,
                        title=excluded.title,
                        content=excluded.content,
                        size_bytes=excluded.size_bytes,
                        indexed_at=excluded.indexed_at
                    """,
                    (key, digest, title, text, len(raw_bytes), now),
                )
                if has_fts:
                    conn.execute("DELETE FROM brain_fts WHERE path = ?", (key,))
                    conn.execute(
                        "INSERT INTO brain_fts(path, title, content) VALUES (?, ?, ?)",
                        (key, title, text),
                    )
                indexed += 1
            if seen >= cap:
                break
        conn.commit()
        total = conn.execute("SELECT COUNT(*) FROM brain_docs").fetchone()[0]
    finally:
        conn.close()

    return {
        "ok": True,
        "source_dir": str(root),
        "db_path": str(db_file),
        "fts5_enabled": has_fts,
        "indexed": indexed,
        "unchanged": unchanged,
        "skipped_secret_files": skipped_secrets,
        "total_docs": total,
        "cloud_egress_bytes": 0,
    }


def brain_search(
    query: str,
    limit: int = 8,
    db_path: str = "",
) -> dict[str, Any]:
    """Search the local SQLite FTS5 brain and return cited paths and snippets (0 cloud egress)."""
    q = (query or "").strip()
    if len(q) < 2:
        return {"ok": False, "error": "query must be at least 2 characters"}
    db_file = _resolve_db(db_path)
    if not db_file.is_file():
        return {"ok": True, "query": q, "count": 0, "hits": [], "db_path": str(db_file)}
    cap = max(1, min(int(limit), 50))
    conn, has_fts = _connect_db(db_file)
    hits: list[dict[str, Any]] = []
    try:
        used_fts = False
        if has_fts:
            tokens = re.findall(r"[A-Za-z0-9_]+", q)
            fts_query = " OR ".join(f'"{tok}"' for tok in tokens[:10])
            if fts_query:
                try:
                    rows = conn.execute(
                        """
                        SELECT path, title,
                               snippet(brain_fts, 2, '[', ']', '...', 24) AS snip,
                               bm25(brain_fts) AS rank
                        FROM brain_fts
                        WHERE brain_fts MATCH ?
                        ORDER BY rank ASC
                        LIMIT ?
                        """,
                        (fts_query, cap),
                    ).fetchall()
                    used_fts = True
                    for p, title, snip, rank in rows:
                        hits.append(
                            {
                                "path": p,
                                "title": title,
                                "snippet": snip,
                                "score": round(float(rank), 4),
                            }
                        )
                except sqlite3.OperationalError as exc:
                    logger.debug("FTS5 query fallback for %r: %s", q, exc)
        if not used_fts:
            like = f"%{q}%"
            rows = conn.execute(
                """
                SELECT path, title, substr(content, 1, 240)
                FROM brain_docs
                WHERE content LIKE ? OR title LIKE ?
                LIMIT ?
                """,
                (like, like, cap),
            ).fetchall()
            for p, title, snip in rows:
                hits.append({"path": p, "title": title, "snippet": snip, "score": 0.0})
    finally:
        conn.close()

    return {
        "ok": True,
        "query": q,
        "count": len(hits),
        "hits": hits,
        "db_path": str(db_file),
        "cloud_egress_bytes": 0,
    }


def brain_status(db_path: str = "") -> dict[str, Any]:
    """Report local brain index stats and optional companion retrieval/ontology ports."""
    db_file = _resolve_db(db_path)
    doc_count = 0
    total_bytes = 0
    last_indexed = None
    fts_ok = False
    if db_file.is_file():
        conn, fts_ok = _connect_db(db_file)
        try:
            row = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0), MAX(indexed_at) FROM brain_docs"
            ).fetchone()
            if row:
                doc_count, total_bytes, last_indexed = int(row[0]), int(row[1]), row[2]
        finally:
            conn.close()

    return {
        "ok": True,
        "standalone_ready": True,
        "db_path": str(db_file),
        "fts5_enabled": fts_ok,
        "doc_count": doc_count,
        "indexed_bytes": total_bytes,
        "last_indexed_at": last_indexed,
        "companions": {
            "aither_retrieval_8171_up": _port_open("127.0.0.1", 8171),
            "auto_ontology_mcp_3403_up": _port_open("127.0.0.1", 3403),
        },
    }


def brain_openaw_sync_plan(
    project_slug: str,
    source_dir: str = "",
    db_path: str = "",
) -> dict[str, Any]:
    """Build an opt-in sync plan linking local indexed docs with an openaw.org workspace."""
    slug = re.sub(r"[^a-z0-9._-]+", "-", (project_slug or "").strip().lower()).strip("-")
    if not slug:
        return {"ok": False, "error": "valid project_slug is required"}
    st = brain_status(db_path=db_path)
    return {
        "ok": True,
        "project_slug": slug,
        "workspace_url": f"https://www.openaw.org/#p={slug}",
        "aitherone_docs_url": f"https://www.openaw.org/one?project={slug}",
        "local_docs_indexed": st["doc_count"],
        "source_dir": str(Path(source_dir).expanduser()) if source_dir else "",
        "requires_explicit_opt_in": True,
        "steps": [
            "1. Index local docs offline: brain_index_dir(<source_dir>)",
            "2. Review documents before upload (zero cloud egress by default).",
            f"3. Push approved markdown into openaw.org via openaw_one_docs(project={slug!r}).",
        ],
    }
