"""SQLite database connection management and schema migrations."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from osint_toolkit.config import get_settings

CURRENT_SCHEMA_VERSION = 1

_CREATE_INVESTIGATIONS_TABLE = """
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL,
    flags_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    results_json TEXT NOT NULL,
    notable_findings_json TEXT NOT NULL,
    finding_count INTEGER NOT NULL,
    notable_count INTEGER NOT NULL
);
"""

_CREATE_FINDINGS_TABLE = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    module TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    data_json TEXT NOT NULL,
    severity TEXT NOT NULL,
    sources_json TEXT NOT NULL
);
"""

_CREATE_ENTITIES_TABLE = """
CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    attributes_json TEXT NOT NULL,
    sources_json TEXT NOT NULL
);
"""

_CREATE_RELATIONSHIPS_TABLE = """
CREATE TABLE IF NOT EXISTS relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL,
    source_value TEXT NOT NULL,
    source_attributes_json TEXT NOT NULL,
    source_sources_json TEXT NOT NULL,
    destination_type TEXT NOT NULL,
    destination_value TEXT NOT NULL,
    destination_attributes_json TEXT NOT NULL,
    destination_sources_json TEXT NOT NULL,
    kind TEXT NOT NULL
);
"""

_CREATE_FINDINGS_INDEX = """
CREATE INDEX IF NOT EXISTS idx_findings_investigation_id
ON findings(investigation_id);
"""

_CREATE_ENTITIES_INDEX = """
CREATE INDEX IF NOT EXISTS idx_entities_investigation_id
ON entities(investigation_id);
"""

_CREATE_RELATIONSHIPS_INDEX = """
CREATE INDEX IF NOT EXISTS idx_relationships_investigation_id
ON relationships(investigation_id);
"""

MIGRATIONS: tuple[tuple[int, tuple[str, ...]], ...] = (
    (
        1,
        (
            _CREATE_INVESTIGATIONS_TABLE,
            _CREATE_FINDINGS_TABLE,
            _CREATE_ENTITIES_TABLE,
            _CREATE_RELATIONSHIPS_TABLE,
            _CREATE_FINDINGS_INDEX,
            _CREATE_ENTITIES_INDEX,
            _CREATE_RELATIONSHIPS_INDEX,
            "PRAGMA user_version = 1",
        ),
    ),
)


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return the current SQLite PRAGMA user_version."""
    row = conn.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row is not None else 0


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Apply all pending schema migrations in order using PRAGMA user_version."""
    current = get_schema_version(conn)
    for version, statements in MIGRATIONS:
        if version > current:
            with conn:
                for sql in statements:
                    conn.execute(sql)
            current = version
    return current


def open_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Open a SQLite connection, create parent directories, and apply migrations."""
    target_path = db_path if db_path is not None else get_settings().db_path
    if str(target_path) != ":memory:":
        target_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(target_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    apply_migrations(conn)
    return conn
