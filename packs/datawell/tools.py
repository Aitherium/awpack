"""Decision-Card-gated DataWell (Databricks-compatible) lakehouse tools.

Zero external dependencies (Python stdlib only). Covers DataWell's
Databricks-compatible lakehouse API surface:
- Unity Catalog browse (`GET /api/2.1/unity-catalog/{catalogs,schemas,tables}`)
- Safe parameterized read-only SQL (`POST /api/2.0/sql/statements`)
- Workspace notebooks list & export (`GET /api/2.0/workspace/{list,export}`)
- Jobs & runs list + fail-closed trigger (`GET /api/2.1/jobs/*`,
  `POST /api/2.1/jobs/run-now`)
- Unity Catalog permission audit
  (`GET /api/2.1/unity-catalog/permissions/{securable_type}/{full_name}`)
- MLflow experiment & run summaries (`GET /api/2.0/mlflow/experiments/search`,
  `POST /api/2.0/mlflow/runs/search`)
- Cross-suite OccupySaaS Hydra analytics snapshot sync (`/api/datawell/1/sync`)

Security invariants:
- Every mutation (`datawell_jobs_manage(action="trigger")`,
  `datawell_suite_sync(dry_run=False)`) fails closed behind an explicit
  Decision Card gate (`approved=True` + non-empty `decision_card_id`) and
  persists to a `0600` local sovereign ledger (`0700` parent dir).
- Live mutating calls additionally enforce fail-closed authentication
  (`DATAWELL_API_TOKEN` or `DATABRICKS_TOKEN` must be set).
- `datawell_sql_query` rejects DML/DDL/DCL keywords, stacked queries (`;`),
  SQL comments (`--`, `/*`), and non-scalar parameters.
- Live HTTP calls enforce HTTPS-only URLs, reject embedded credentials,
  validate literal AND DNS-resolved IPs against private/loopback/link-local/
  CGNAT/multicast/unspecified/reserved/metadata ranges, disable HTTP redirects
  (`_NoRedirectHandler`), cap responses at 2 MiB, strictly validate path
  segments, and redact secrets from errors.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import re
import secrets
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_MAX_SQL_LEN = 4000
_IDENT_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,119}$")
_FULL_NAME_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,179}$")
_PARAM_KEY_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,63}$")
_WS_PATH_RE = re.compile(r"^/[a-zA-Z0-9/_ .-]{0,255}$")
_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

_DISALLOWED_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "localhost",
        "0.0.0.0",
        "::1",
        "::",
    }
)
_DISALLOWED_SUFFIXES = (
    ".local",
    ".internal",
    ".localhost",
    ".metadata.google.internal",
    ".metadata.goog",
    ".instance-data",
)

VALID_BROWSE_LEVELS = ("catalogs", "schemas", "tables")
VALID_NOTEBOOK_ACTIONS = ("list", "export")
VALID_EXPORT_FORMATS = ("SOURCE", "JUPYTER", "HTML", "DBC")
VALID_JOB_ACTIONS = ("list_jobs", "list_runs", "trigger")
VALID_SECURABLE_TYPES = (
    "catalog",
    "schema",
    "table",
    "volume",
    "function",
    "external_location",
)
VALID_MLFLOW_ACTIONS = ("list_experiments", "list_runs")
VALID_SYNC_SOURCES = (
    "zeroauthy",
    "salescompel",
    "signxline",
    "gidora",
    "servidora",
    "sophidora",
    "whisperwell",
    "serenehr",
    "greetwell",
)

_ALLOWED_SQL_PREFIXES = ("select", "with", "show", "describe", "explain")
_FORBIDDEN_SQL_RE = re.compile(
    r"\b("
    r"drop|delete|update|insert|merge|alter|truncate|create|replace|grant|"
    r"revoke|copy|exec|execute|call|vacuum|optimize|restore|set|use|attach|"
    r"detach|pragma|load|into"
    r")\b",
    re.IGNORECASE,
)

_BROAD_PRINCIPALS = frozenset({"account users", "all users", "public", "*"})
_RISKY_PRIVILEGES = frozenset(
    {
        "ALL_PRIVILEGES",
        "MANAGE",
        "MODIFY",
        "CREATE_CATALOG",
        "CREATE_EXTERNAL_LOCATION",
        "WRITE_FILES",
    }
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so credentials never pivot to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for DataWell API requests",
            headers,
            fp,
        )


def _strip_ctrl(raw: str) -> str:
    return _CTRL_RE.sub("", str(raw or "")).strip()


def _clean_ident(raw: str, label: str = "identifier") -> tuple[str, str]:
    val = (raw or "").strip()
    if not val or val in (".", "..") or ".." in val or not _IDENT_RE.match(val):
        return "", f"Invalid {label}: {raw!r}"
    return val, ""


def _clean_full_name(raw: str, label: str = "full_name") -> tuple[str, str]:
    val = (raw or "").strip()
    if not val or ".." in val or not _FULL_NAME_RE.match(val):
        return "", f"Invalid {label}: {raw!r}"
    return val, ""


def _clean_workspace_path(raw: str) -> tuple[str, str]:
    val = (raw or "").strip()
    if not val or _CTRL_RE.search(val) or not _WS_PATH_RE.match(val):
        return "", f"Invalid workspace path: {raw!r}"
    parts = [p for p in val.split("/") if p]
    if any(p in (".", "..") for p in parts):
        return "", f"Path traversal disallowed in workspace path: {raw!r}"
    return val, ""


def _redact_secret(text: str, token: str = "") -> str:
    out = str(text or "")
    if token:
        out = out.replace(token, "[REDACTED]")
    out = re.sub(r"(?i)(Bearer\s+|Basic\s+)[A-Za-z0-9._~+/=-]+", r"\1[REDACTED]", out)
    return out[:300]


def _check_ip_allowed(raw_ip: str) -> tuple[bool, str]:
    ip = ipaddress.ip_address(raw_ip)
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    ):
        return False, f"Refused disallowed DataWell address: {ip}"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return False, f"Refused CGNAT DataWell address: {ip}"
    return True, ""


def _validate_base_url(datawell_url: str) -> tuple[bool, str, str]:
    base = (datawell_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        return False, "", "datawell_url must be a valid https:// URL"
    if parsed.username or parsed.password:
        return False, "", "datawell_url must not contain embedded credentials"
    host = parsed.hostname.strip().lower().strip("[]").rstrip(".")
    if not host or host in _DISALLOWED_HOSTS or any(host.endswith(s) for s in _DISALLOWED_SUFFIXES):
        return False, "", f"Refused disallowed DataWell host: {host}"
    if re.fullmatch(r"\d+", host) or re.fullmatch(r"0x[0-9a-f]+", host):
        return False, "", f"Refused numeric DataWell host: {host}"
    try:
        ok_ip, ip_err = _check_ip_allowed(host)
        if not ok_ip:
            return False, "", ip_err
        return True, base, ""
    except ValueError:
        logger.debug("DataWell host %s is a hostname; resolving via DNS", host)
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, "", f"DNS resolution failed for DataWell host {host}: {exc}"
    if not infos:
        return False, "", f"DataWell host resolved to no addresses: {host}"
    for info in infos:
        addr = str(info[4][0])
        ok_ip, ip_err = _check_ip_allowed(addr)
        if not ok_ip:
            return False, "", ip_err
    return True, base, ""


def _get_api_token() -> tuple[str, str]:
    raw = os.environ.get("DATAWELL_API_TOKEN") or os.environ.get("DATABRICKS_TOKEN") or ""
    if _CTRL_RE.search(raw):
        return "", "Malformed DATAWELL_API_TOKEN: control characters are disallowed"
    return raw.strip(), ""


def _auth_headers() -> tuple[dict[str, str], str, str]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "awpack-datawell/0.1.0",
    }
    token, tok_err = _get_api_token()
    if tok_err:
        return headers, "", tok_err
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers, token, ""


def _http_json(
    base_url: str,
    method: str,
    path_and_query: str,
    payload: dict[str, Any] | None = None,
    timeout_s: float = 5.0,
    require_auth: bool = False,
) -> tuple[bool, Any, str]:
    ok_url, clean_base, url_err = _validate_base_url(base_url)
    if not ok_url:
        return False, None, url_err

    headers, token, tok_err = _auth_headers()
    if tok_err:
        return False, None, tok_err
    if require_auth and not token:
        return (
            False,
            None,
            "Fail-closed auth: DATAWELL_API_TOKEN is required for live mutating calls",
        )

    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(
        f"{clean_base}{path_and_query}",
        data=data,
        headers=headers,
        method=method.upper(),
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=max(1.0, float(timeout_s))) as resp:
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                return False, None, "Response exceeded 2 MiB safety limit"
            if not raw:
                return True, {}, ""
            try:
                return True, json.loads(raw.decode("utf-8")), ""
            except ValueError as exc:
                return False, None, f"Invalid JSON response: {exc}"
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(512).decode("utf-8", errors="ignore")
        except Exception as read_exc:
            logger.debug("Could not read HTTP error body: %s", read_exc)
        msg = _redact_secret(f"HTTP {exc.code}: {body or exc.reason}", token)
        return False, None, msg
    except Exception as exc:
        return False, None, _redact_secret(f"Request failed: {exc}", token)


def _resolve_ledger(ledger_path: str = "") -> Path:
    if (ledger_path or "").strip():
        return Path(ledger_path).expanduser().resolve()
    env_path = (os.environ.get("DATAWELL_LEDGER_PATH") or "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve()
    return (Path.home() / ".aither" / "datawell" / "datawell_ledger.json").resolve()


def _default_ledger() -> dict[str, Any]:
    return {
        "catalogs": [
            {"name": "main", "comment": "Default sovereign lakehouse catalog"},
        ],
        "schemas": [
            {"catalog_name": "main", "name": "hydra_sync", "comment": "OccupySaaS suite sync"},
        ],
        "tables": [],
        "notebooks": [],
        "jobs": [],
        "runs": [],
        "permissions": {},
        "experiments": [],
        "mlflow_runs": [],
        "sync_receipts": [],
        "pending_cards": [],
    }


def _read_ledger(path: Path) -> dict[str, Any]:
    base = _default_ledger()
    if not path.is_file():
        return base
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        if isinstance(data, dict):
            for key, default_val in base.items():
                val = data.get(key)
                if isinstance(default_val, list):
                    base[key] = val if isinstance(val, list) else list(default_val)
                elif isinstance(default_val, dict):
                    base[key] = val if isinstance(val, dict) else dict(default_val)
    except (OSError, ValueError) as exc:
        logger.debug("Could not read DataWell ledger %s: %s", path, exc)
    return base


def _write_ledger_0600(path: Path, ledger: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped on %s: %s", path.parent, exc)
    tmp = path.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(ledger, fh, indent=2, sort_keys=True)
            fh.write("\n")
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError as unlink_exc:
            logger.debug("Could not remove temp ledger %s: %s", tmp, unlink_exc)
        raise
    os.replace(str(tmp), str(path))
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped on %s: %s", path, exc)


def _validate_readonly_sql(statement: str) -> tuple[bool, str, str]:
    raw = (statement or "").strip()
    if not raw:
        return False, "", "SQL statement is required"
    if len(raw) > _MAX_SQL_LEN:
        return False, "", f"SQL statement exceeds {_MAX_SQL_LEN} character limit"
    if "\x00" in raw:
        return False, "", "SQL statement contains invalid NUL byte"
    if "--" in raw or "/*" in raw or "*/" in raw:
        return False, "", "SQL comments (-- or /* */) are disallowed in safe read-only mode"
    if ";" in raw:
        return False, "", "Stacked SQL statements (;) are disallowed"
    first_tok = raw.split(None, 1)[0].lower()
    if first_tok not in _ALLOWED_SQL_PREFIXES:
        return (
            False,
            "",
            f"Only read-only queries ({', '.join(_ALLOWED_SQL_PREFIXES)}) are allowed",
        )
    # Strip single-quoted string literals before keyword scanning.
    scrubbed = re.sub(r"'(?:''|[^'])*'", "''", raw)
    match = _FORBIDDEN_SQL_RE.search(scrubbed)
    if match:
        return False, "", f"Disallowed SQL keyword in read-only query: {match.group(1).upper()}"
    return True, raw, ""


def _validate_sql_parameters(
    parameters: dict[str, Any] | None,
) -> tuple[bool, list[dict[str, str]], str]:
    if parameters is None:
        return True, [], ""
    if not isinstance(parameters, dict):
        return False, [], "parameters must be a dict of name -> scalar value"
    if len(parameters) > 32:
        return False, [], "parameters cannot exceed 32 entries"
    bound: list[dict[str, str]] = []
    for k, v in parameters.items():
        key = str(k or "").strip()
        if not _PARAM_KEY_RE.match(key):
            return False, [], f"Invalid SQL parameter name: {k!r}"
        if not isinstance(v, (str, int, float, bool)):
            return False, [], f"SQL parameter {key!r} must be a scalar value"
        if isinstance(v, float) and not math.isfinite(v):
            return False, [], f"SQL parameter {key!r} must be a finite number"
        sval = str(v)
        if "\x00" in sval or len(sval) > 256:
            return False, [], f"SQL parameter {key!r} exceeds 256 chars or contains NUL"
        if isinstance(v, bool):
            ptype = "BOOLEAN"
        elif isinstance(v, int):
            ptype = "BIGINT"
        elif isinstance(v, float):
            ptype = "DOUBLE"
        else:
            ptype = "STRING"
        bound.append({"name": key, "value": sval, "type": ptype})
    return True, bound, ""


def datawell_catalog_browse(
    level: str = "catalogs",
    catalog: str = "",
    schema: str = "",
    limit: int = 50,
    datawell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Browse Unity Catalog catalogs, schemas, or tables."""
    lvl = (level or "catalogs").strip().lower()
    if lvl not in VALID_BROWSE_LEVELS:
        return {"ok": False, "error": f"level must be one of {VALID_BROWSE_LEVELS}"}
    lim = max(1, min(200, int(limit)))

    clean_cat = ""
    clean_sch = ""
    if lvl in ("schemas", "tables"):
        clean_cat, err = _clean_ident(catalog, "catalog")
        if err:
            return {"ok": False, "error": err}
    if lvl == "tables":
        clean_sch, err = _clean_ident(schema, "schema")
        if err:
            return {"ok": False, "error": err}

    if (datawell_url or "").strip():
        if lvl == "catalogs":
            endpoint = f"/api/2.1/unity-catalog/catalogs?max_results={lim}"
        elif lvl == "schemas":
            qs = urllib.parse.urlencode({"catalog_name": clean_cat, "max_results": lim})
            endpoint = f"/api/2.1/unity-catalog/schemas?{qs}"
        else:
            qs = urllib.parse.urlencode(
                {"catalog_name": clean_cat, "schema_name": clean_sch, "max_results": lim}
            )
            endpoint = f"/api/2.1/unity-catalog/tables?{qs}"
        ok, data, err = _http_json(datawell_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        rows = data.get(lvl, []) if isinstance(data, dict) else []
        items = rows if isinstance(rows, list) else []
        return {
            "ok": True,
            "source": "live",
            "level": lvl,
            "endpoint": endpoint,
            "count": len(items[:lim]),
            "items": items[:lim],
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    items = [r for r in ledger[lvl] if isinstance(r, dict)]
    if lvl in ("schemas", "tables"):
        items = [r for r in items if str(r.get("catalog_name", "")) == clean_cat]
    if lvl == "tables":
        items = [r for r in items if str(r.get("schema_name", "")) == clean_sch]
    return {
        "ok": True,
        "source": "local_ledger",
        "level": lvl,
        "count": len(items[:lim]),
        "items": items[:lim],
        "ledger_path": str(path),
    }


def datawell_sql_query(
    statement: str,
    warehouse_id: str = "default",
    parameters: dict[str, Any] | None = None,
    max_rows: int = 100,
    datawell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Execute a safe parameterized read-only SQL query via SQL Statements API."""
    ok_sql, clean_sql, sql_err = _validate_readonly_sql(statement)
    if not ok_sql:
        return {"ok": False, "error": sql_err}
    clean_wh, wh_err = _clean_ident(warehouse_id, "warehouse_id")
    if wh_err:
        return {"ok": False, "error": wh_err}
    ok_params, bound_params, p_err = _validate_sql_parameters(parameters)
    if not ok_params:
        return {"ok": False, "error": p_err}
    row_cap = max(1, min(1000, int(max_rows)))

    if (datawell_url or "").strip():
        endpoint = "/api/2.0/sql/statements"
        payload: dict[str, Any] = {
            "warehouse_id": clean_wh,
            "statement": clean_sql,
            "row_limit": row_cap,
            "disposition": "INLINE",
            "format": "JSON_ARRAY",
        }
        if bound_params:
            payload["parameters"] = bound_params
        ok, data, err = _http_json(
            datawell_url, "POST", endpoint, payload=payload, timeout_s=timeout_s
        )
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        return {
            "ok": True,
            "source": "live",
            "endpoint": endpoint,
            "warehouse_id": clean_wh,
            "parameters": bound_params,
            "result": data,
        }

    path = _resolve_ledger(ledger_path)
    ledger = _read_ledger(path)
    tables = [t for t in ledger["tables"] if isinstance(t, dict)]
    matched_rows: list[dict[str, Any]] = []
    lower_sql = clean_sql.lower()
    for tbl in tables:
        tname = str(tbl.get("name", "")).lower()
        if tname and tname in lower_sql:
            sample = tbl.get("sample_rows")
            if isinstance(sample, list):
                matched_rows = [r for r in sample if isinstance(r, dict)][:row_cap]
                break
    return {
        "ok": True,
        "source": "local_ledger",
        "read_only": True,
        "warehouse_id": clean_wh,
        "statement": clean_sql,
        "parameters": bound_params,
        "row_count": len(matched_rows),
        "rows": matched_rows,
        "cloud_egress_bytes": 0,
        "ledger_path": str(path),
    }


def datawell_notebooks_list_export(
    action: str = "list",
    path: str = "/",
    export_format: str = "SOURCE",
    datawell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """List workspace notebooks or export a notebook's source."""
    act = (action or "list").strip().lower()
    if act not in VALID_NOTEBOOK_ACTIONS:
        return {"ok": False, "error": f"action must be one of {VALID_NOTEBOOK_ACTIONS}"}
    clean_path, p_err = _clean_workspace_path(path)
    if p_err:
        return {"ok": False, "error": p_err}
    fmt = (export_format or "SOURCE").strip().upper()
    if fmt not in VALID_EXPORT_FORMATS:
        return {"ok": False, "error": f"export_format must be one of {VALID_EXPORT_FORMATS}"}

    if (datawell_url or "").strip():
        if act == "list":
            qs = urllib.parse.urlencode({"path": clean_path})
            endpoint = f"/api/2.0/workspace/list?{qs}"
        else:
            qs = urllib.parse.urlencode({"path": clean_path, "format": fmt})
            endpoint = f"/api/2.0/workspace/export?{qs}"
        ok, data, err = _http_json(datawell_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        if act == "list":
            objs = data.get("objects", []) if isinstance(data, dict) else []
            return {
                "ok": True,
                "source": "live",
                "action": act,
                "path": clean_path,
                "count": len(objs) if isinstance(objs, list) else 0,
                "objects": objs if isinstance(objs, list) else [],
            }
        return {
            "ok": True,
            "source": "live",
            "action": act,
            "path": clean_path,
            "format": fmt,
            "export": data,
        }

    lpath = _resolve_ledger(ledger_path)
    ledger = _read_ledger(lpath)
    nbs = [n for n in ledger["notebooks"] if isinstance(n, dict)]
    if act == "list":
        prefix = clean_path.rstrip("/")
        matched = [
            n
            for n in nbs
            if not prefix or str(n.get("path", "")).startswith(prefix)
        ]
        return {
            "ok": True,
            "source": "local_ledger",
            "action": act,
            "path": clean_path,
            "count": len(matched),
            "objects": matched,
            "ledger_path": str(lpath),
        }

    found = next((n for n in nbs if str(n.get("path", "")) == clean_path), None)
    if found is None:
        return {"ok": False, "source": "local_ledger", "error": f"Notebook not found: {clean_path}"}
    return {
        "ok": True,
        "source": "local_ledger",
        "action": act,
        "path": clean_path,
        "format": fmt,
        "notebook": found,
        "ledger_path": str(lpath),
    }


def datawell_jobs_manage(
    action: str = "list_jobs",
    job_id: str = "",
    run_params: dict[str, Any] | None = None,
    approved: bool = False,
    decision_card_id: str = "",
    limit: int = 25,
    datawell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """List lakehouse jobs/runs or trigger a job behind fail-closed auth & Decision Card."""
    act = (action or "list_jobs").strip().lower()
    if act not in VALID_JOB_ACTIONS:
        return {"ok": False, "error": f"action must be one of {VALID_JOB_ACTIONS}"}
    lim = max(1, min(100, int(limit)))

    clean_jid = ""
    if (job_id or "").strip():
        clean_jid, jerr = _clean_ident(job_id, "job_id")
        if jerr:
            return {"ok": False, "error": jerr}

    if act in ("list_jobs", "list_runs"):
        if (datawell_url or "").strip():
            if act == "list_jobs":
                endpoint = f"/api/2.1/jobs/list?limit={lim}"
            else:
                q: dict[str, Any] = {"limit": lim}
                if clean_jid:
                    q["job_id"] = clean_jid
                endpoint = f"/api/2.1/jobs/runs/list?{urllib.parse.urlencode(q)}"
            ok, data, err = _http_json(datawell_url, "GET", endpoint, timeout_s=timeout_s)
            if not ok:
                return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
            key = "jobs" if act == "list_jobs" else "runs"
            rows = data.get(key, []) if isinstance(data, dict) else []
            items = rows if isinstance(rows, list) else []
            return {
                "ok": True,
                "source": "live",
                "action": act,
                "endpoint": endpoint,
                "count": len(items[:lim]),
                key: items[:lim],
            }

        lpath = _resolve_ledger(ledger_path)
        ledger = _read_ledger(lpath)
        key = "jobs" if act == "list_jobs" else "runs"
        items = [r for r in ledger[key] if isinstance(r, dict)]
        if act == "list_runs" and clean_jid:
            items = [r for r in items if str(r.get("job_id", "")) == clean_jid]
        return {
            "ok": True,
            "source": "local_ledger",
            "action": act,
            "count": len(items[:lim]),
            key: items[:lim],
            "ledger_path": str(lpath),
        }

    # action == "trigger"
    if not clean_jid:
        return {"ok": False, "error": "job_id is required when action='trigger'"}

    clean_params: dict[str, str] = {}
    if run_params is not None:
        if not isinstance(run_params, dict) or len(run_params) > 20:
            return {"ok": False, "error": "run_params must be a dict with at most 20 entries"}
        for k, v in run_params.items():
            key = str(k or "").strip()
            if not _PARAM_KEY_RE.match(key):
                return {"ok": False, "error": f"Invalid run parameter key: {k!r}"}
            if not isinstance(v, (str, int, float, bool)):
                return {"ok": False, "error": f"Run parameter {key!r} must be scalar"}
            if isinstance(v, float) and not math.isfinite(v):
                return {"ok": False, "error": f"Run parameter {key!r} must be a finite number"}
            clean_params[key] = _strip_ctrl(str(v))[:256]

    lpath = _resolve_ledger(ledger_path)
    ledger = _read_ledger(lpath)
    now = datetime.now(timezone.utc).isoformat()
    card_ref = _strip_ctrl(decision_card_id)

    if not approved or not card_ref:
        card_id = f"dc_dw_job_{secrets.token_hex(5)}"
        ledger["pending_cards"].append(
            {
                "card_id": card_id,
                "action": "datawell_jobs_manage:trigger",
                "job_id": clean_jid,
                "run_params": clean_params,
                "created_at": now,
            }
        )
        _write_ledger_0600(lpath, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "job_id": clean_jid,
            "mutated": False,
            "ledger_path": str(lpath),
        }

    live_result: Any = None
    if (datawell_url or "").strip():
        payload: dict[str, Any] = {"job_id": clean_jid}
        if clean_params:
            payload["notebook_params"] = clean_params
        ok_live, live_data, live_err = _http_json(
            datawell_url,
            "POST",
            "/api/2.1/jobs/run-now",
            payload=payload,
            timeout_s=timeout_s,
            require_auth=True,
        )
        if not ok_live:
            return {
                "ok": False,
                "source": "live",
                "endpoint": "/api/2.1/jobs/run-now",
                "error": live_err,
            }
        live_result = live_data

    run_rec = {
        "run_id": f"dwr_{secrets.token_hex(5)}",
        "job_id": clean_jid,
        "run_params": clean_params,
        "status": "triggered",
        "decision_card_id": card_ref,
        "created_at": now,
    }
    ledger["runs"].append(run_rec)
    _write_ledger_0600(lpath, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": "triggered",
        "mutated": True,
        "run": run_rec,
        "ledger_path": str(lpath),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out


def _audit_assignments(assignments: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for entry in assignments:
        if not isinstance(entry, dict):
            continue
        principal = str(entry.get("principal", "")).strip()
        privs = entry.get("privileges") or []
        if not isinstance(privs, list):
            continue
        norm_privs = [str(p).strip().upper() for p in privs]
        if principal.lower() in _BROAD_PRINCIPALS:
            findings.append(
                {
                    "severity": "high",
                    "rule": "broad_principal",
                    "principal": principal,
                    "privileges": norm_privs,
                }
            )
        risky = [p for p in norm_privs if p in _RISKY_PRIVILEGES]
        if risky:
            findings.append(
                {
                    "severity": "medium",
                    "rule": "excessive_privilege",
                    "principal": principal,
                    "privileges": risky,
                }
            )
    return findings


def datawell_unity_permissions_audit(
    securable_type: str = "catalog",
    full_name: str = "main",
    datawell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Audit Unity Catalog permission grants and flag broad/excessive privileges."""
    stype = (securable_type or "catalog").strip().lower()
    if stype not in VALID_SECURABLE_TYPES:
        return {"ok": False, "error": f"securable_type must be one of {VALID_SECURABLE_TYPES}"}
    clean_name, nerr = _clean_full_name(full_name, "full_name")
    if nerr:
        return {"ok": False, "error": nerr}

    if (datawell_url or "").strip():
        quoted = urllib.parse.quote(clean_name, safe="")
        endpoint = f"/api/2.1/unity-catalog/permissions/{stype}/{quoted}"
        ok, data, err = _http_json(datawell_url, "GET", endpoint, timeout_s=timeout_s)
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        raw = data.get("privilege_assignments", []) if isinstance(data, dict) else []
        assignments = [a for a in raw if isinstance(a, dict)] if isinstance(raw, list) else []
        findings = _audit_assignments(assignments)
        return {
            "ok": True,
            "source": "live",
            "endpoint": endpoint,
            "securable_type": stype,
            "full_name": clean_name,
            "assignments": assignments,
            "findings": findings,
            "compliant": len(findings) == 0,
        }

    lpath = _resolve_ledger(ledger_path)
    ledger = _read_ledger(lpath)
    key = f"{stype}:{clean_name}"
    raw = ledger["permissions"].get(key, [])
    assignments = [a for a in raw if isinstance(a, dict)] if isinstance(raw, list) else []
    findings = _audit_assignments(assignments)
    return {
        "ok": True,
        "source": "local_ledger",
        "securable_type": stype,
        "full_name": clean_name,
        "assignments": assignments,
        "findings": findings,
        "compliant": len(findings) == 0,
        "ledger_path": str(lpath),
    }


def datawell_mlflow_experiments(
    action: str = "list_experiments",
    experiment_id: str = "",
    filter_string: str = "",
    limit: int = 25,
    datawell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """List MLflow experiments or summarize experiment runs."""
    act = (action or "list_experiments").strip().lower()
    if act not in VALID_MLFLOW_ACTIONS:
        return {"ok": False, "error": f"action must be one of {VALID_MLFLOW_ACTIONS}"}
    lim = max(1, min(100, int(limit)))
    filt = _strip_ctrl(filter_string)[:256]

    clean_eid = ""
    if act == "list_runs":
        clean_eid, eerr = _clean_ident(experiment_id, "experiment_id")
        if eerr:
            return {"ok": False, "error": eerr}

    if (datawell_url or "").strip():
        if act == "list_experiments":
            params: dict[str, Any] = {"max_results": lim}
            if filt:
                params["filter"] = filt
            endpoint = f"/api/2.0/mlflow/experiments/search?{urllib.parse.urlencode(params)}"
            ok, data, err = _http_json(datawell_url, "GET", endpoint, timeout_s=timeout_s)
            if not ok:
                return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
            rows = data.get("experiments", []) if isinstance(data, dict) else []
            exps = rows if isinstance(rows, list) else []
            return {
                "ok": True,
                "source": "live",
                "action": act,
                "endpoint": endpoint,
                "count": len(exps[:lim]),
                "experiments": exps[:lim],
            }
        endpoint = "/api/2.0/mlflow/runs/search"
        payload: dict[str, Any] = {"experiment_ids": [clean_eid], "max_results": lim}
        if filt:
            payload["filter"] = filt
        ok, data, err = _http_json(
            datawell_url, "POST", endpoint, payload=payload, timeout_s=timeout_s
        )
        if not ok:
            return {"ok": False, "source": "live", "endpoint": endpoint, "error": err}
        rows = data.get("runs", []) if isinstance(data, dict) else []
        runs = rows if isinstance(rows, list) else []
        return {
            "ok": True,
            "source": "live",
            "action": act,
            "endpoint": endpoint,
            "experiment_id": clean_eid,
            "count": len(runs[:lim]),
            "runs": runs[:lim],
        }

    lpath = _resolve_ledger(ledger_path)
    ledger = _read_ledger(lpath)
    if act == "list_experiments":
        exps = [e for e in ledger["experiments"] if isinstance(e, dict)]
        if filt:
            fl = filt.lower()
            exps = [e for e in exps if fl in json.dumps(e).lower()]
        return {
            "ok": True,
            "source": "local_ledger",
            "action": act,
            "count": len(exps[:lim]),
            "experiments": exps[:lim],
            "ledger_path": str(lpath),
        }

    runs = [
        r
        for r in ledger["mlflow_runs"]
        if isinstance(r, dict) and str(r.get("experiment_id", "")) == clean_eid
    ]
    return {
        "ok": True,
        "source": "local_ledger",
        "action": act,
        "experiment_id": clean_eid,
        "count": len(runs[:lim]),
        "runs": runs[:lim],
        "ledger_path": str(lpath),
    }


def datawell_suite_sync(
    source_pack: str,
    target_catalog: str = "main",
    target_schema: str = "hydra_sync",
    table_name: str = "",
    dry_run: bool = True,
    approved: bool = False,
    decision_card_id: str = "",
    datawell_url: str = "",
    ledger_path: str = "",
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    """Plan or execute a Decision-Card-gated OccupySaaS suite snapshot sync."""
    src = (source_pack or "").strip().lower()
    if src not in VALID_SYNC_SOURCES:
        return {"ok": False, "error": f"source_pack must be one of {VALID_SYNC_SOURCES}"}
    clean_cat, cerr = _clean_ident(target_catalog, "target_catalog")
    if cerr:
        return {"ok": False, "error": cerr}
    clean_sch, serr = _clean_ident(target_schema, "target_schema")
    if serr:
        return {"ok": False, "error": serr}
    raw_tbl = (table_name or "").strip() or f"{src}_snapshot"
    clean_tbl, terr = _clean_ident(raw_tbl, "table_name")
    if terr:
        return {"ok": False, "error": terr}

    fqn = f"{clean_cat}.{clean_sch}.{clean_tbl}"
    if dry_run:
        return {
            "ok": True,
            "status": "dry_run",
            "mutated": False,
            "source_pack": src,
            "target_table": fqn,
            "endpoint": "/api/datawell/1/sync",
            "cloud_egress_bytes": 0,
        }

    lpath = _resolve_ledger(ledger_path)
    ledger = _read_ledger(lpath)
    now = datetime.now(timezone.utc).isoformat()
    card_ref = _strip_ctrl(decision_card_id)

    if not approved or not card_ref:
        card_id = f"dc_dw_sync_{secrets.token_hex(5)}"
        ledger["pending_cards"].append(
            {
                "card_id": card_id,
                "action": "datawell_suite_sync",
                "source_pack": src,
                "target_table": fqn,
                "created_at": now,
            }
        )
        _write_ledger_0600(lpath, ledger)
        return {
            "ok": True,
            "status": "pending_approval",
            "requires_decision_card": True,
            "card_id": card_id,
            "source_pack": src,
            "target_table": fqn,
            "mutated": False,
            "ledger_path": str(lpath),
        }

    live_result: Any = None
    if (datawell_url or "").strip():
        payload = {
            "source_pack": src,
            "target_catalog": clean_cat,
            "target_schema": clean_sch,
            "table_name": clean_tbl,
        }
        ok_live, live_data, live_err = _http_json(
            datawell_url,
            "POST",
            "/api/datawell/1/sync",
            payload=payload,
            timeout_s=timeout_s,
            require_auth=True,
        )
        if not ok_live:
            return {
                "ok": False,
                "source": "live",
                "endpoint": "/api/datawell/1/sync",
                "error": live_err,
            }
        live_result = live_data

    receipt = {
        "sync_id": f"dws_{secrets.token_hex(5)}",
        "source_pack": src,
        "target_table": fqn,
        "status": "synced",
        "decision_card_id": card_ref,
        "created_at": now,
    }
    ledger["sync_receipts"].append(receipt)
    _write_ledger_0600(lpath, ledger)
    out: dict[str, Any] = {
        "ok": True,
        "status": "synced",
        "mutated": True,
        "receipt": receipt,
        "ledger_path": str(lpath),
    }
    if live_result is not None:
        out["live_result"] = live_result
    return out
