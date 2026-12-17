"""Read-only access to legacy SQLite snapshots for one-time import, never used by the server."""
import sqlite3
from contextlib import closing
from pathlib import Path


TABLES = ("events", "incidents", "evidence", "incident_reviews", "quarantine", "notification_outbox")


def connect_existing(path):
    path = Path(path).resolve()
    if path.with_name(path.name + "-wal").exists():
        raise ValueError("Import a consistent standalone backup, not a live SQLite database with a WAL file")
    # A standalone snapshot must also be readable from a read-only mount without creating -shm.
    return sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True, timeout=30)


def inventory(connection):
    integrity = connection.execute("PRAGMA integrity_check").fetchall()
    if integrity != [("ok",)] or connection.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("Database integrity or foreign key check failed")
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not set(TABLES[:4]) <= tables:
        raise ValueError("Not a LogWatch database")
    counts = {table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in TABLES if table in tables}
    if "settings" in tables:
        row = connection.execute("SELECT value FROM settings WHERE key='classifier'").fetchone()
        counts["classifier"] = row[0] if row else None
    columns = {row[1] for row in connection.execute("PRAGMA table_info(incidents)")}
    if "previous_incident_id" in columns and connection.execute("""SELECT 1 FROM incidents AS i
        WHERE i.previous_incident_id IS NOT NULL AND NOT EXISTS
            (SELECT 1 FROM incidents WHERE id=i.previous_incident_id) LIMIT 1""").fetchone():
        raise ValueError("A prior episode has no incident record")
    if connection.execute("""SELECT 1 FROM incidents WHERE evidence_count <>
        (SELECT COUNT(*) FROM evidence WHERE incident_id=incidents.id) LIMIT 1""").fetchone():
        raise ValueError("Incident evidence count is inconsistent")
    return counts


def verify(path):
    with closing(connect_existing(path)) as connection, connection:
        connection.execute("BEGIN")
        return inventory(connection)
