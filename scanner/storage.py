"""
Local storage for tool snapshots.

Deliberately SQLite, not Supabase, to start: this is the smallest stack
that proves the point, and it means the scanner runs with zero setup.
Supabase is a genuine drop-in later (see supabase_sync.py) if you want the
sponsor-tech bonus or a shared/team view - same rows, different backend.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).parent.parent / "trust_store.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_name TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    schema_hash TEXT NOT NULL,
    description TEXT NOT NULL,
    input_schema_json TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    is_current INTEGER NOT NULL DEFAULT 1
);
"""


CALL_LOG_SCHEMA = """
CREATE TABLE IF NOT EXISTS call_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    server_name TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    action TEXT NOT NULL,
    severity TEXT NOT NULL,
    reason TEXT NOT NULL
);
"""


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(SCHEMA)
    conn.execute(CALL_LOG_SCHEMA)
    return conn


def log_call(conn: sqlite3.Connection, server_name: str, tool_name: str, arguments_json: str,
             action: str, severity: str, reason: str) -> None:
    conn.execute(
        """
        INSERT INTO call_log (timestamp, server_name, tool_name, arguments_json, action, severity, reason)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (_now(), server_name, tool_name, arguments_json, action, severity, reason),
    )
    conn.commit()


def get_current_snapshot(conn: sqlite3.Connection, server_name: str, tool_name: str) -> dict | None:
    row = conn.execute(
        """
        SELECT schema_hash, description, input_schema_json, first_seen, last_seen
        FROM tool_snapshots
        WHERE server_name = ? AND tool_name = ? AND is_current = 1
        """,
        (server_name, tool_name),
    ).fetchone()
    if row is None:
        return None
    return {
        "schema_hash": row[0],
        "description": row[1],
        "input_schema_json": row[2],
        "first_seen": row[3],
        "last_seen": row[4],
    }


def record_seen_unchanged(conn: sqlite3.Connection, server_name: str, tool_name: str) -> None:
    """Bump last_seen on the current snapshot - no content change, just a fresh scan."""
    conn.execute(
        """
        UPDATE tool_snapshots SET last_seen = ?
        WHERE server_name = ? AND tool_name = ? AND is_current = 1
        """,
        (_now(), server_name, tool_name),
    )
    conn.commit()


def record_new_or_changed(conn: sqlite3.Connection, server_name: str, tool_name: str, schema_hash: str,
                           description: str, input_schema_json: str) -> None:
    """
    Insert a new current snapshot. If an older one exists for this tool,
    mark it as no longer current (we keep it - that history IS the audit
    trail your report reads from).
    """
    conn.execute(
        """
        UPDATE tool_snapshots SET is_current = 0
        WHERE server_name = ? AND tool_name = ? AND is_current = 1
        """,
        (server_name, tool_name),
    )
    now = _now()
    conn.execute(
        """
        INSERT INTO tool_snapshots
            (server_name, tool_name, schema_hash, description, input_schema_json,
             first_seen, last_seen, is_current)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1)
        """,
        (server_name, tool_name, schema_hash, description, input_schema_json, now, now),
    )
    conn.commit()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
