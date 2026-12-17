"""Copy a verified SQLite snapshot into an empty LogWatch PostgreSQL database."""
import argparse
import json
import os
import sqlite3
from contextlib import closing

from logwatch.legacy_sqlite import connect_existing, inventory
from logwatch.postgres import PostgresStore, configured_dsn
from logwatch.server import classifier_from_environment


TABLES = {
    "events": ("id", "event_id", "timestamp", "ts", "service", "source_ip", "level", "message", "category", "raw",
               "confidence", "classifier", "decision_source", "decision_reason", "model_version", "model_threshold",
               "received_at", "received_ts", "timestamp_source", "transport_peer", "app_event_id", "recovery"),
    "incidents": ("id", "type", "service", "source_ip", "severity", "status", "start_ts", "end_ts", "evidence_count",
                  "reason", "sealed_ts", "recovered_ts", "previous_incident_id", "classifier", "assignee"),
    "evidence": ("incident_id", "event_id"),
    "incident_reviews": ("id", "incident_id", "previous_status", "status", "comment", "timestamp", "actor"),
    "quarantine": ("id", "fingerprint", "service", "raw", "error", "received_ts", "last_seen_ts", "attempts", "resolved_ts"),
    "source_stats": ("service", "accepted", "duplicates", "rejected", "last_received_ts", "last_event_ts", "last_delay_seconds"),
    "notification_outbox": ("id", "incident_id", "payload", "created_ts", "available_ts", "attempts", "lease_until",
                            "lease_token", "delivered_ts", "last_error"),
}


def migrate(source, store):
    with closing(connect_existing(source)) as sqlite, sqlite:
        sqlite.execute("BEGIN")
        expected = inventory(sqlite)
        name = expected.get("classifier") or "rules-v1"
        if name != store.classifier.name:
            raise ValueError(f"Configure the destination classifier to match the snapshot ({name})")
        table_exists = {row[0] for row in sqlite.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        sqlite.row_factory = sqlite3.Row
        store.initialize()
        with store.db:
            tables = (*TABLES, "ingest_lanes", "ingest_jobs", "ingest_totals")
            store.db.execute("LOCK TABLE " + ", ".join(sorted(tables)) + " IN SHARE ROW EXCLUSIVE MODE")
            for table in tables:
                if store.db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                    raise ValueError("The destination must be empty")
            store.db.execute("SET CONSTRAINTS ALL DEFERRED")
            counts = {}
            identity_tables = []
            for table, supported in TABLES.items():
                if table not in table_exists:
                    continue
                available = {row["name"] for row in sqlite.execute(f"PRAGMA table_info({table})")}
                fields = [field for field in supported if field in available]
                extra = []
                if table == "events":
                    extra.append("message_folded")
                    if "classifier" not in fields:
                        extra.append("classifier")
                if table == "incidents" and "classifier" not in fields:
                    extra.append("classifier")
                columns = fields + extra
                sql = f"INSERT INTO {table} ({','.join(columns)}) VALUES ({','.join('%s' for _ in columns)})"
                rows = sqlite.execute(f"SELECT {','.join(fields)} FROM {table}")
                with store.db.connection.cursor() as cursor:
                    while batch := rows.fetchmany(500):
                        values = [tuple(row) + tuple(row["message"].casefold() if field == "message_folded" else name
                                                     for field in extra) for row in batch]
                        cursor.executemany(sql, values)
                counts[table] = store.db.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                if table in expected and expected[table] != counts[table]:
                    raise ValueError(f"Count differs after copying {table}")
                if "id" in fields:
                    identity_tables.append(table)
            store.db.execute("SET CONSTRAINTS ALL IMMEDIATE")
            if "settings" in table_exists:
                for row in sqlite.execute("SELECT key,value FROM settings WHERE key NOT IN ('classifier','schema_version')"):
                    store.db.execute("INSERT INTO settings(key,value) VALUES (?,?)", tuple(row))
            for table in identity_tables:
                next_id = store.db.execute(f"SELECT COALESCE(MAX(id),0)+1 AS n FROM {table}").fetchone()["n"]
                store.db.execute(f"ALTER TABLE {table} ALTER COLUMN id RESTART WITH {next_id}")
        return {"classifier": name, **counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="Path to a SQLite backup")
    args = parser.parse_args()
    with PostgresStore(configured_dsn(), classifier_from_environment()) as store:
        print(json.dumps(migrate(args.snapshot, store)))


if __name__ == "__main__":
    main()
