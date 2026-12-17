import json
import argparse
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from contextlib import ExitStack
from unittest.mock import patch

from logwatch.access import Access
from logwatch.classification import RuleClassifier
from logwatch.sandbox import SandboxStore as Store
from logwatch.core import ReviewConflict
from logwatch.retention import prune
from logwatch.postgres import inventory
from logwatch.notifications import deliver
from logwatch.policy import PolicyClassifier, load_policy
from logwatch.sandbox import make_test_server as make_server
from scripts.check_install import check, read_env
from scripts.setup_instance import create
from scripts.postgres_maintenance import Tools, identifier, rotate as rotate_backups
from logwatch.upgrade import activate
from scripts.client import analyzer_request
from urllib.request import urlopen


def failure(identifier):
    return {"event_id": identifier, "service": "test", "message": "Database connection failed"}


class PolicyTests(unittest.TestCase):
    def test_external_source_raw_dedup_threshold_exclusion_and_recovery(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            path.write_bytes(Path("config/policy.example.json").read_bytes())
            store = Store(PolicyClassifier(RuleClassifier(), path))
            self.addCleanup(store.close)
            now = datetime.now(timezone.utc)
            def source(i, message, **extra):
                content = {"id": str(i), "msg": message, "time": now.isoformat(), "client": {"ip": "192.0.2.1"}, **extra}
                return {"service": "my-app", "log": json.dumps(content)}
            rows = [source(i, "Bad credentials", http={"route": "/session", "status": 401}) for i in range(5)]
            self.assertEqual(store.ingest(rows)["accepted"], 5)
            self.assertEqual(store.ingest(rows)["duplicates"], 5)
            incident = store.incidents()[0]
            self.assertEqual((incident["type"], incident["evidence_count"]), ("brute_force", 5))
            self.assertEqual(json.loads(store.raw_event(store.events()[0]["id"])["raw"]), rows[-1])
            store.ingest([source(6, "Authentication failed", http={"route": "/me", "status": 401})])
            self.assertEqual(store.events()[0]["category"], "normal")
            store.ingest([source(7, "Storage unavailable")])
            store.ingest([source(8, "Storage restored", time=(now + timedelta(seconds=1)).isoformat())])
            outage = next(i for i in store.incidents() if i["type"] == "database_unavailable")
            self.assertIsNotNone(outage["recovered_ts"])

    def test_changed_threshold_disabled_rule_and_invalid_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            data = {"version": 1, "rules": {"authentication_failure": {"threshold": 2}, "dependency_unavailable": {"enabled": False}}}
            path.write_text(json.dumps(data))
            store = Store(PolicyClassifier(RuleClassifier(), path))
            self.addCleanup(store.close)
            store.ingest([{"message": "Authentication failed", "source_ip": "192.0.2.1"} for _ in range(2)] + [failure("outage")])
            self.assertEqual([i["type"] for i in store.incidents()], ["brute_force"])
            for bad in ({"version": 1, "rules": {"authentication_failure": {"threshold": 0}}},
                        {"version": 1, "matches": [{"service": "x", "contains": "y", "category": []}]},
                        {"version": 1, "sources": {"x": {"fields": {"typo": "msg"}}}}):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    path.write_text(json.dumps(bad))
                    load_policy(path)

    def test_policy_identity_prevents_silent_changes_and_allows_delayed_delivery(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            path.write_text(json.dumps({"version": 1, "max_event_age_hours": 168}))
            store = Store(PolicyClassifier(RuleClassifier(), path))
            store.ingest([{**failure("old"), "timestamp": (datetime.now(timezone.utc)-timedelta(days=3)).isoformat()}])
            self.addCleanup(store.close)
            store.db.connection.close()
            path.write_text(json.dumps({"version": 1, "max_event_age_hours": 24}))
            with self.assertRaisesRegex(ValueError, "Classifier differs"):
                store.reopen(PolicyClassifier(RuleClassifier(), path))


class NotificationTests(unittest.TestCase):
    def test_outbox_is_atomic_and_survives_restart_with_one_message_per_card(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as cleanup:
            store = Store()
            store.notifications_enabled = True
            with patch.object(store, "queue_notifications", side_effect=RuntimeError("outbox unavailable")):
                with self.assertRaises(RuntimeError):
                    store.ingest([failure("rollback")])
            self.assertEqual(store.events(), [])
            store.ingest([failure("a"), failure("b")])
            self.assertEqual(store.notification_metrics()["pending"], 1)
            cleanup.callback(store.close)
            store.db.connection.close()
            store = store.reopen()
            cleanup.callback(store.close)
            job = store.claim_notification(now=10**11)
            self.assertEqual(json.loads(job["payload"])["event"], "incident.created")
            self.assertIsNone(store.claim_notification(now=10**11 + 1))
            # Another process can reclaim an expired lease; the old owner cannot acknowledge it.
            other = store.reopen()
            cleanup.callback(other.close)
            reclaimed = other.claim_notification(now=10**11 + 61)
            store.finish_notification(job, now=10**11 + 62)
            self.assertEqual(store.notification_metrics()["pending"], 1)
            other.finish_notification(reclaimed, now=10**11 + 63)
            self.assertEqual(store.notification_metrics()["delivered"], 1)

    def test_webhook_failure_retries_same_identity_without_raw_logs(self):
        received = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                received.append((dict(self.headers), json.loads(self.rfile.read(int(self.headers['Content-Length'])))))
                self.send_response(503 if len(received) == 1 else 204)
                self.end_headers()
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        store = Store()
        try:
            store.notifications_enabled = True
            store.ingest([{**failure("notify"), "private_token": "secret-must-not-leak"}])
            url = f"http://127.0.0.1:{server.server_port}"
            now = 10**11
            self.assertTrue(deliver(store, url, "receiver-token", "https://logwatch.example", now=now))
            self.assertFalse(deliver(store, url, now=now + 1))
            self.assertTrue(deliver(store, url, "receiver-token", now=now + 3))
            self.assertEqual(store.notification_metrics()["delivered"], 1)
            self.assertEqual(received[0][0]["Idempotency-Key"], received[1][0]["Idempotency-Key"])
            self.assertNotIn("secret-must-not-leak", json.dumps(received))
            self.assertEqual(received[0][0]["Authorization"], "Bearer receiver-token")
        finally:
            store.close()
            server.shutdown()
            thread.join()
            server.server_close()

    def test_retention_preserves_pending_notifications(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Store()
            store.notifications_enabled = True
            store.ingest([failure("protected")])
            with store.db:
                store.db.execute("UPDATE incidents SET status='closed',sealed_ts=1,end_ts=1")
            self.assertEqual(inventory(store)["notification_outbox"], 1)
            self.assertEqual(prune(store, event_days=1, incident_days=1, quarantine_days=1, apply=True)["incidents"], 0)
            store.close()


class InstallationTests(unittest.TestCase):
    def test_policy_upgrade_preserves_reviews_and_separates_detection_versions(self):
        with tempfile.TemporaryDirectory() as folder:
            policy = Path(folder) / "policy.json"
            policy.write_text(json.dumps({"version": 1, "rules": {"authentication_failure": {"threshold": 2}}}))
            new = PolicyClassifier(RuleClassifier(), policy)
            store = Store()
            records = [{"event_id": str(i), "service": "web", "source_ip": "192.0.2.1", "message": "Authentication failed"} for i in range(5)]
            store.ingest(records)
            old = store.incidents()[0]
            reviewed = store.review(old['id'], {"status": "confirmed", "expected_status": "open", "expected_revision": 0}, actor="alice")
            assigned = store.assign(old['id'], {"assignee": "Bob", "expected_revision": reviewed['review_revision']}, actor="alice")
            with self.assertRaises(ReviewConflict):
                store.assign(old['id'], {"assignee": "stale", "expected_revision": 0})
            self.assertFalse(activate(store, new, 'rules-v1')['changed'])
            self.assertTrue(activate(store, new, 'rules-v1', apply=True)['changed'])
            self.addCleanup(store.close)
            store.db.connection.close()
            store = store.reopen(new)
            try:
                store.ingest([{**records[0], 'event_id': 'new-1'}])
                self.assertEqual(len(store.incidents()), 1)
                store.ingest([{**records[0], 'event_id': 'new-2'}])
                self.assertEqual(len(store.incidents()), 2)
                self.assertEqual(store.detail(old['id'])['assignee'], 'Bob')
                self.assertEqual(store.detail(old['id'])['evidence_count'], 5)
                self.assertEqual(store.detail(old['id'])['reviews'][0]['actor'], 'alice')
                self.assertEqual({i['classifier'] for i in store.incidents()}, {'rules-v1', new.name})
            finally:
                store.close()

    def test_newer_schema_is_rejected_without_processing(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Store()
            with store.db:
                store.db.execute("UPDATE settings SET value='999' WHERE key='schema_version'")
            self.addCleanup(store.close)
            store.db.connection.close()
            with self.assertRaisesRegex(ValueError, "newer"):
                store.reopen()

    def test_generated_credentials_and_probe_with_protected_http(self):
        with tempfile.TemporaryDirectory() as folder:
            path = create(folder)
            before = path.read_bytes()
            with self.assertRaises(FileExistsError):
                create(folder)
            self.assertEqual(path.read_bytes(), before)
            values = read_env(path)
            with patch.dict("os.environ", values):
                access = Access.from_environment()
            server = make_server(port=0, access=access)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                self.assertTrue(check(f"http://127.0.0.1:{server.server_port}", values)["ingestion"])
                self.assertEqual(server.store.incidents(), [])
                with patch.dict("os.environ", {"LOGWATCH_ENV_FILE": str(path)}):
                    with urlopen(analyzer_request('/api/session', f"http://127.0.0.1:{server.server_port}")) as response:
                        self.assertEqual(json.load(response)['role'], 'operator')
            finally:
                server.shutdown()
                thread.join()
                server.server_close()
                server.store.close()

    def test_required_auth_rejects_missing_credentials(self):
        with patch.dict("os.environ", {"LOGWATCH_REQUIRE_AUTH": "1"}, clear=True), self.assertRaises(ValueError):
            Access.from_environment()

    def test_rotation_keeps_foreign_files(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            for number in range(4):
                (directory / f"logwatch-pg-20261217T00000000000{number}Z.dump").write_bytes(b"backup")
                (directory / f"logwatch-pg-20261217T00000000000{number}Z.dump.sha256").write_text("hash")
            foreign = directory / "manual.dump"
            foreign.write_bytes(b"manual")
            rotate_backups(directory, 2)
            self.assertTrue(foreign.exists())
            self.assertEqual(len(list(directory.glob("logwatch-pg-*.dump"))), 2)

    def test_postgres_restore_checks_checksum_before_creating_database(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "backup.dump"
            archive.write_bytes(b"corrupt")
            archive.with_suffix(".dump.sha256").write_text("incorrect")
            tools = Tools("isolated", [])
            with patch.object(tools, "run") as run, self.assertRaises(ValueError):
                tools.restore(archive, "restored")
            run.assert_not_called()
            with self.assertRaises(argparse.ArgumentTypeError):
                identifier("unsafe;DROP DATABASE x")
