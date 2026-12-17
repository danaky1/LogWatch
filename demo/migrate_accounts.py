"""One-time import of legacy demo accounts. The SQLite file is opened read-only."""
import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from demo.auth import Accounts


def migrate(path, accounts):
    path = Path(path).resolve()
    if path.with_name(path.name + "-wal").exists():
        raise ValueError("Use a consistent standalone backup, not a live account database")
    uri = path.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as source, source, accounts.connect() as target:
        source.execute("BEGIN")
        if source.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("Invalid legacy account database")
        target.execute("LOCK TABLE demo_users,demo_sessions IN SHARE ROW EXCLUSIVE MODE")
        if target.execute("SELECT 1 FROM demo_users LIMIT 1").fetchone():
            raise ValueError("Destination demo accounts must be empty; import before starting demo-app")
        users = source.execute("SELECT name,salt,hash,role FROM users").fetchall()
        sessions = source.execute("SELECT token,name,expires FROM sessions").fetchall()
        with target.cursor() as cursor:
            cursor.executemany("INSERT INTO demo_users VALUES (%s,%s,%s,%s)", users)
            cursor.executemany("INSERT INTO demo_sessions VALUES (%s,%s,%s)", sessions)
    return {"users": len(users), "sessions": len(sessions)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    print(json.dumps(migrate(args.snapshot, Accounts())))


if __name__ == "__main__":
    main()
