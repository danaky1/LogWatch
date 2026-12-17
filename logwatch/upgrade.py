"""Activate a new detection policy without deleting historical decisions. Run offline."""
import argparse
import json
from datetime import datetime, timezone
from uuid import uuid4

from logwatch.postgres import PostgresStore, configured_dsn


class StoredClassifier:
    def __init__(self, name):
        self.name = name

    def predict(self, message):
        raise RuntimeError("The migration classifier cannot process events")


def activate(store, classifier, expected, *, apply=False, queued=True):
    with store.lock, store.db:
        current = store.db.execute("SELECT value FROM settings WHERE key='classifier'").fetchone()["value"]
        if current != expected:
            raise ValueError("Stored classifier differs from --expected")
        if current == classifier.name:
            return {"previous": current, "next": classifier.name, "changed": False}
        if queued and store.db.execute("SELECT 1 FROM ingest_jobs LIMIT 1").fetchone():
            raise ValueError("Drain or resolve all PostgreSQL jobs before changing the classifier")
        if apply:
            changed = store.db.execute("UPDATE settings SET value=? WHERE key='classifier' AND value=?",
                                       (classifier.name, expected)).rowcount
            if changed != 1:
                raise ValueError("Classifier changed concurrently")
            history = json.dumps({"previous": expected, "next": classifier.name, "timestamp": datetime.now(timezone.utc).isoformat()})
            store.db.execute("INSERT INTO settings(key,value) VALUES (?,?)", ("classifier_update:" + uuid4().hex, history))
        return {"previous": current, "next": classifier.name, "changed": apply}


def main():
    from logwatch.server import classifier_from_environment
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected", required=True, help="Current classifier identifier from /health")
    parser.add_argument("--apply", action="store_true", help="Apply after stopping analyzer, workers and notifications")
    args = parser.parse_args()
    classifier = classifier_from_environment()
    with PostgresStore(configured_dsn(), StoredClassifier(args.expected)) as store:
        current = store.db.execute("SELECT value FROM settings WHERE key='classifier'").fetchone()
        if current is None or current["value"] != args.expected:
            parser.error("Stored classifier differs from --expected")
        store.initialize()
        result = activate(store, classifier, args.expected, apply=args.apply, queued=True)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
