"""SQLite database layer (spec section 22).

Models: users, assets, authorization_records, scans, findings, reports,
monitoring_jobs, monitoring_results, audit_logs, settings.
Passwords/secrets are never stored in plaintext (users table stores only a
salted hash placeholder field; authentication is intentionally not enabled
in v1 — the schema is authentication-ready per spec section 21).
"""
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from . import config

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    name TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authorization_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER REFERENCES assets(id),
    target TEXT NOT NULL,
    authorization_confirmed INTEGER NOT NULL DEFAULT 0,
    scope_confirmed INTEGER NOT NULL DEFAULT 0,
    confirmed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER REFERENCES assets(id),
    target_url TEXT NOT NULL,
    scan_type TEXT NOT NULL DEFAULT 'website',
    profile TEXT NOT NULL DEFAULT 'standard',
    status TEXT NOT NULL DEFAULT 'running',
    started_at TEXT NOT NULL,
    finished_at TEXT,
    findings_count INTEGER NOT NULL DEFAULT 0,
    risk_summary TEXT NOT NULL DEFAULT '{}',
    raw_results TEXT NOT NULL DEFAULT '{}',
    error TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    finding_uid TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    asset TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'Informational',
    confidence TEXT NOT NULL DEFAULT 'Medium',
    evidence TEXT NOT NULL DEFAULT '',
    detection_method TEXT NOT NULL DEFAULT '',
    discovered_at TEXT NOT NULL,
    business_impact TEXT NOT NULL DEFAULT '',
    recommended_fix TEXT NOT NULL DEFAULT '',
    "references" TEXT NOT NULL DEFAULT '',
    verification_status TEXT NOT NULL DEFAULT 'Open'
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    format TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    file_path TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS monitoring_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_url TEXT NOT NULL,
    checks TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    last_run_at TEXT,
    authorization_confirmed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS monitoring_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER REFERENCES monitoring_jobs(id) ON DELETE CASCADE,
    run_at TEXT NOT NULL,
    results TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_conn() -> sqlite3.Connection:
    path = Path(config.DATABASE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with _lock, get_conn() as conn:
        conn.executescript(SCHEMA)


def audit(event: str, detail: str = "") -> None:
    try:
        with _lock, get_conn() as conn:
            conn.execute(
                "INSERT INTO audit_logs (event, detail, created_at) VALUES (?, ?, ?)",
                (event, detail[:2000], now_iso()),
            )
    except Exception:
        pass  # auditing must never break the app


def row_to_dict(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    for key in ("risk_summary", "raw_results", "results"):
        if key in d and isinstance(d[key], str):
            try:
                d[key] = json.loads(d[key])
            except Exception:
                pass
    if "checks" in d and isinstance(d["checks"], str):
        try:
            d["checks"] = json.loads(d["checks"])
        except Exception:
            pass
    return d
