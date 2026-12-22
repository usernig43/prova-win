"""Accesso a SQLite. Le tabelle dei segnali tengono i dati grezzi per fonte, `cve` è la vista ordinabile."""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS kev (
    cve_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT, date_added TEXT, due_date TEXT,
    ransomware TEXT, required_action TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS euvd (cve_id TEXT PRIMARY KEY, euvd_id TEXT NOT NULL, since TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS epss (
    cve_id TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL, percentile_7d REAL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS epss_percentile ON epss(percentile);
CREATE TABLE IF NOT EXISTS exploit (
    cve_id TEXT NOT NULL, source TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL,
    published TEXT, first_seen TEXT,
    PRIMARY KEY (cve_id, source, name)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cve (
    id TEXT PRIMARY KEY, state TEXT NOT NULL, title TEXT, vendor TEXT, product TEXT,
    published TEXT, updated TEXT, cvss_score REAL, severity TEXT, rce INTEGER, auth_required INTEGER,
    ssvc_exploitation TEXT, ssvc_automatable TEXT, activity TEXT,
    kev INTEGER NOT NULL DEFAULT 0, ransomware INTEGER NOT NULL DEFAULT 0,
    exploit_sources TEXT NOT NULL DEFAULT '', epss REAL, watched INTEGER NOT NULL DEFAULT 0,
    confidence INTEGER NOT NULL DEFAULT 0,
    euvd INTEGER NOT NULL DEFAULT 0, search TEXT NOT NULL DEFAULT '',
    score INTEGER NOT NULL DEFAULT 0, tier TEXT NOT NULL DEFAULT 'P4', fetched_at TEXT NOT NULL,
    record TEXT NOT NULL);  -- ultima colonna: è la più grande e così le scansioni non la leggono
CREATE INDEX IF NOT EXISTS cve_order ON cve(state, tier, score DESC, activity DESC, id, kev, euvd, watched, exploit_sources, cvss_score, epss, search);
DROP INDEX IF EXISTS cve_list;
CREATE INDEX IF NOT EXISTS cve_activity ON cve(state, activity, tier);
CREATE INDEX IF NOT EXISTS cve_watched ON cve(state, score) WHERE watched=1;
CREATE TABLE IF NOT EXISTS package_advisory (
    ecosystem TEXT NOT NULL, name TEXT NOT NULL, id TEXT NOT NULL, cve_id TEXT, title TEXT, severity TEXT,
    ranges TEXT NOT NULL, versions TEXT NOT NULL, PRIMARY KEY (ecosystem, name, id)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS package_advisory_cve ON package_advisory(cve_id);
CREATE INDEX IF NOT EXISTS package_advisory_id ON package_advisory(id);
CREATE TABLE IF NOT EXISTS sbom (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, format TEXT NOT NULL, uploaded_at TEXT NOT NULL,
    components INTEGER NOT NULL, skipped INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sbom_component (
    sbom_id INTEGER NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
    PRIMARY KEY (sbom_id, ecosystem, name, version)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sbom_match (
    sbom_id INTEGER NOT NULL, ecosystem TEXT NOT NULL, component TEXT NOT NULL, version TEXT NOT NULL, advisory TEXT NOT NULL,
    cve_id TEXT, fixed TEXT, severity TEXT, title TEXT, PRIMARY KEY (sbom_id, ecosystem, component, version, advisory)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sbom_match_cve ON sbom_match(cve_id);
CREATE TABLE IF NOT EXISTS watchlist (term TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS request_queue (cve_id TEXT PRIMARY KEY, requested_at TEXT NOT NULL, error TEXT);
CREATE TABLE IF NOT EXISTS report (
    id INTEGER PRIMARY KEY AUTOINCREMENT, cve_id TEXT NOT NULL, created_at TEXT NOT NULL,
    template TEXT NOT NULL, language TEXT NOT NULL, context TEXT NOT NULL, score TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS report_cve ON report(cve_id, id DESC);
CREATE TABLE IF NOT EXISTS source_state (
    name TEXT PRIMARY KEY, last_attempt TEXT, last_success TEXT, data_date TEXT, records INTEGER,
    error TEXT, etag TEXT, cursor TEXT);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: Path | None = None) -> sqlite3.Connection:
    path = Path(path or settings.DB_PATH)
    conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init(path: Path | None = None) -> None:
    path = Path(path or settings.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    with session(path) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(cve)")}
        if columns and "search" not in columns:  # archivi della prima versione
            conn.executescript("ALTER TABLE cve ADD COLUMN euvd INTEGER NOT NULL DEFAULT 0;"
                               "ALTER TABLE cve ADD COLUMN search TEXT NOT NULL DEFAULT '';"
                               "DROP INDEX IF EXISTS cve_rank; DROP INDEX IF EXISTS cve_search;")
        conn.executescript(SCHEMA)


@contextmanager
def session(path: Path | None = None):
    conn = connect(path)
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_meta(conn, key: str, default=None):
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def set_meta(conn, key: str, value: str) -> None:
    conn.execute("INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
