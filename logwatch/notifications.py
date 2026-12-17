"""Durable webhook outbox with leases and at-least-once delivery."""
import argparse
import hashlib
import json
import os
import signal
from threading import Event
from pathlib import Path
from time import time
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4


OUTBOX_SQL = """
CREATE TABLE IF NOT EXISTS notification_outbox (
    id {identity} PRIMARY KEY,
    incident_id {integer} NOT NULL UNIQUE REFERENCES incidents(id) ON DELETE CASCADE,
    payload text NOT NULL, created_ts double precision NOT NULL,
    available_ts double precision NOT NULL, attempts integer NOT NULL DEFAULT 0,
    lease_until double precision NOT NULL DEFAULT 0, lease_token text,
    delivered_ts double precision, last_error text
);
CREATE INDEX IF NOT EXISTS notification_due ON notification_outbox(available_ts,id) WHERE delivered_ts IS NULL;
"""


class NotificationStore:
    def queue_notifications(self, event):
        if not self.notifications_enabled:
            return
        rows = self.db.execute("""SELECT i.id,i.type,i.service,i.source_ip,i.severity,i.start_ts,i.end_ts,i.evidence_count
            FROM incidents i JOIN evidence e ON e.incident_id=i.id WHERE e.event_id=?""", (event["id"],)).fetchall()
        for row in rows:
            now = time()
            self.db.execute("""INSERT INTO notification_outbox(incident_id,payload,created_ts,available_ts)
                VALUES (?,?,?,?) ON CONFLICT(incident_id) DO NOTHING""",
                (row["id"], json.dumps({"event": "incident.created", "incident": dict(row)}), now, now))

    def notification_metrics(self):
        with self.lock:
            row = self.db.execute("""SELECT
                COUNT(CASE WHEN delivered_ts IS NULL THEN 1 END) AS pending,
                COUNT(CASE WHEN delivered_ts IS NOT NULL THEN 1 END) AS delivered,
                COUNT(CASE WHEN delivered_ts IS NULL AND attempts>0 THEN 1 END) AS retrying,
                MIN(CASE WHEN delivered_ts IS NULL THEN created_ts END) AS oldest_ts
                FROM notification_outbox""").fetchone()
        return {**dict(row), "enabled": self.notifications_enabled}

    def claim_notification(self, now=None):
        now = time() if now is None else now
        token = uuid4().hex
        with self.lock, self.db:
            row = self.db.execute("""UPDATE notification_outbox SET lease_token=?,lease_until=?,attempts=attempts+1
                WHERE id=(SELECT id FROM notification_outbox
                  WHERE delivered_ts IS NULL AND available_ts<=? AND lease_until<=? ORDER BY id LIMIT 1)
                AND delivered_ts IS NULL AND lease_until<=? RETURNING *""", (token, now + 60, now, now, now)).fetchone()
        return dict(row) if row else None

    def finish_notification(self, job, error=None, now=None):
        now = time() if now is None else now
        with self.lock, self.db:
            self.db.execute("""UPDATE notification_outbox SET delivered_ts=?,last_error=?,available_ts=?,lease_until=0,lease_token=NULL
                WHERE id=? AND lease_token=?""", (now if error is None else None, error,
                now + min(3600, 2 ** min(job["attempts"], 12)), job["id"], job["lease_token"]))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # Do not forward the webhook secret to a redirected destination.


def deliver(store, url, token="", public_url="", *, now=None):
    job = store.claim_notification(now)
    if job is None:
        return False
    payload = json.loads(job["payload"])
    key = hashlib.sha256((str(job["id"]) + ":" + job["payload"]).encode()).hexdigest()
    payload["notification_id"] = key
    if public_url:
        payload["url"] = public_url.rstrip("/") + "/#incident=" + str(job["incident_id"])
    headers = {"Content-Type": "application/json", "Idempotency-Key": key, "User-Agent": "LogWatch-webhook/1"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        request = Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
        with build_opener(NoRedirect()).open(request, timeout=10) as response:
            if not 200 <= response.status < 300:
                raise ValueError("Webhook did not return 2xx")
    except Exception as exc:
        # URLs, secrets and response bodies must not enter application logs or the UI.
        store.finish_notification(job, type(exc).__name__, now=now)
    else:
        store.finish_notification(job, now=now)
    return True


def main():
    from logwatch.server import classifier_from_environment
    from logwatch.postgres import PostgresStore, configured_dsn
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    url = os.environ.get("LOGWATCH_WEBHOOK_URL", "")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        parser.error("Set an http(s) LOGWATCH_WEBHOOK_URL without embedded credentials")
    if os.getenv("LOGWATCH_NOTIFICATIONS_ENABLED") != "1":
        parser.error("Set LOGWATCH_NOTIFICATIONS_ENABLED=1 on the analyzer and notification worker")
    token_file = os.getenv("LOGWATCH_WEBHOOK_TOKEN_FILE")
    token = Path(token_file).read_text(encoding="utf-8").strip() if token_file else os.getenv("LOGWATCH_WEBHOOK_TOKEN", "")
    classifier = classifier_from_environment()
    def connect():
        return PostgresStore(configured_dsn(), classifier)

    def close(store):
        store.close()

    store = None
    stopped = Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    try:
        while not stopped.is_set():
            try:
                if store is None:
                    store = connect()
                    if not store.ready():
                        raise ValueError("Notification worker policy differs from stored data")
                busy = deliver(store, url, token, os.getenv("LOGWATCH_PUBLIC_URL", ""))
            except Exception as exc:
                print(f"Notification storage unavailable ({type(exc).__name__})", flush=True)
                if store is not None:
                    close(store)
                    store = None
                busy = False
            if not busy:
                stopped.wait(1)
    finally:
        if store is not None:
            close(store)


if __name__ == "__main__":
    main()
