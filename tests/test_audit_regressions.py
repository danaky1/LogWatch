import base64
import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from logwatch.access import Access
from logwatch.classification import ContextClassifier, RuleClassifier
from logwatch.sandbox import SandboxStore as Store
from logwatch.retention import prune
from logwatch.postgres import inventory
from logwatch.sandbox import make_test_server as make_server


ORIGIN = datetime.now(timezone.utc)


def event(identifier, seconds=0, **changes):
    return {"event_id": identifier, "timestamp": (ORIGIN + timedelta(seconds=seconds)).isoformat(),
            "service": "demo-app", "source_ip": "192.0.2.1",
            "message": "Database connection failed", **changes}


def review(store, identifier):
    return store.review(identifier, {"status": "closed", "expected_status": "open", "expected_revision": 0},
                        actor="reviewer")


class StorageRegressionTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.addCleanup(self.store.close)

    def test_closed_incident_retains_late_evidence_and_links_new_episode(self):
        self.store.ingest([event("initial", -30)])
        old = self.store.incidents()[0]["id"]
        review(self.store, old)
        self.store.ingest([event("new", 60), event("delayed", -10)])
        new, previous = self.store.incidents()
        self.assertEqual((new["status"], new["previous_incident_id"], new["evidence_count"]), ("open", old, 1))
        self.assertEqual((previous["status"], previous["evidence_count"]), ("closed", 2))
        self.assertEqual(self.store.detail(old)["reviews"][0]["actor"], "reviewer")

    def test_delayed_recovery_splits_an_existing_database_incident(self):
        self.store.ingest([event("initial", -30), event("next", -5)])
        old = self.store.incidents()[0]["id"]
        self.store.ingest([event("restored", -15, method="GET", route="/db", http_status=200, message="Query succeeded")])
        self.store.ingest([event("delayed", -20)])
        new, previous = self.store.incidents()
        self.assertEqual((new["previous_incident_id"], new["evidence_count"]), (old, 1))
        self.assertEqual(previous["recovered_ts"], ORIGIN.timestamp() - 15)
        self.assertEqual({row["event_id"] for row in self.store.detail(old)["events"]}, {"initial", "delayed"})

    def test_closed_login_series_requires_a_new_threshold(self):
        pre = [event(f"first-{i}", -10, message="Authentication failed") for i in range(5)]
        follow = [event(f"next-{i}", 10 + i, message="Authentication failed") for i in range(5)]
        self.store.ingest(pre)
        old = self.store.incidents()[0]["id"]
        review(self.store, old)
        self.store.ingest(follow[:4])
        self.assertEqual(len(self.store.incidents()), 1)
        self.store.ingest(follow[4:])
        fresh = self.store.incidents(status="open", service="demo-app", severity="high",
                                     since=ORIGIN.timestamp(), page_size=5)["items"]
        self.assertEqual([(row["previous_incident_id"], row["evidence_count"]) for row in fresh], [(old, 5)])

    def test_client_groups_and_linked_proxy_logs_are_independent(self):
        base = {"message": "Authentication failed", "transport_peer": "192.0.2.10"}
        records = [event(f"{client}-{i}", source_ip=client, **base) for client in ("192.0.2.1", "192.0.2.2") for i in range(5)]
        proxy = [event("proxy-" + record["event_id"], service="nginx", app_event_id=record["event_id"],
                       source_ip=record["source_ip"], **base) for record in records]
        self.store.ingest(records + proxy)
        self.assertEqual({row["source_ip"]: row["evidence_count"] for row in self.store.incidents()},
                         {"192.0.2.1": 5, "192.0.2.2": 5})
        self.assertTrue(all(row["decision_reason"] == "linked_application_event" for row in self.store.events(service="nginx")))

    def test_mixed_delivery_and_idempotent_native_retries(self):
        local_time = ORIGIN.strftime("%Y-%m-%d %H:%M:%S.%f")
        native = {"service": "postgresql", "source": "stderr", "container_id": "test-db",
                  "log": f"{local_time} UTC [14] 28P01 FATAL:  password verification failed"}
        stale = event("stale", -90000)
        wrapped = {"service": "producer", "log": json.dumps(stale)}
        self.assertEqual(self.store.ingest([native, wrapped, native], partial=True),
                         {"accepted": 1, "duplicates": 1, "rejected": 1})
        result = self.store.events(service="postgresql")[0]
        self.assertEqual(result["timestamp_source"], "source")
        self.assertIsNotNone(result["received_at"])
        quarantine = self.store.quarantined()[0]
        self.assertEqual(quarantine["service"], "demo-app")
        self.assertEqual(json.loads(self.store.quarantine_item(quarantine["id"])["raw"]), wrapped)
        self.assertEqual(self.store.retry_quarantine(quarantine["id"], event("stale")), {"accepted": 1, "duplicates": 0})
        self.assertEqual(self.store.metrics()["quarantine_pending"], 0)

    def test_variable_timestamp_dense_window_and_cursor_ties(self):
        entries = [event(str(i), -20 + i / 1000, message="Authentication failed", level="WARNING") for i in range(250)]
        entries.append(event("tied", -20 + 249 / 1000, message="Authentication failed", level="WARNING"))
        self.store.ingest(entries)
        incident = self.store.incidents()[0]
        self.assertEqual(incident["evidence_count"], len(entries))
        seen, cursor = [], ""
        while True:
            page = self.store.events(service="demo-app", level="warning", page_size=20, cursor=cursor, summary=True)
            seen.extend(row["event_id"] for row in page["items"])
            cursor = page["next_cursor"]
            if not cursor:
                break
        self.assertEqual(seen, [record["event_id"] for record in reversed(entries)])
        self.assertEqual(len(self.store.detail(incident["id"], summary=True)["events"]), 20)

    def test_retention_protects_evidence_and_dry_run_rolls_back(self):
        store = Store()
        try:
            store.ingest([event("protected", -20), event("unlinked", -5, message="Query completed")])
            with store.db:
                store.db.execute("UPDATE events SET ts=1,received_ts=1")
            opts = dict(event_days=1, incident_days=180, quarantine_days=30)
            self.assertEqual(prune(store, **opts)["events"], 1)
            self.assertEqual(inventory(store)["events"], 2)
            self.assertEqual(prune(store, **opts, apply=True)["events"], 1)
            self.assertEqual(inventory(store)["evidence"], 1)
        finally:
            store.close()

    def test_context_switch_records_policy_and_does_not_override_known_normal(self):
        store = Store(classifier=ContextClassifier(RuleClassifier()))
        try:
            base = {"method": "GET", "http_status": 401, "message": "Authentication failed"}
            store.ingest([event("new", route="/new", **base), event("known", route="/me", **base)])
            records = {row["event_id"]: row for row in store.events()}
            self.assertEqual(records["new"]["decision_source"], "ml_fallback")
            self.assertTrue(records["new"]["decision_reason"].startswith("unknown_http_contract:"))
            self.assertEqual(records["known"]["category"], "normal")
        finally:
            store.close()


class ProtectedHTTPTests(unittest.TestCase):
    def test_roles_and_bounded_reads_through_http(self):
        access = Access(("observer", "test-viewer"), ("reviewer", "test-operator"), "test-collector")
        server = make_server(port=0, access=access)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()

        def basic(value):
            return "Basic " + base64.b64encode(value.encode()).decode()

        def request(path, auth="", data=None):
            body = json.dumps(data).encode() if data is not None else None
            url = f"http://127.0.0.1:{server.server_port}" + path
            try:
                with urlopen(Request(url, body, {"Authorization": auth, "Content-Type": "application/json"}), timeout=5) as response:
                    return response.status, json.load(response)
            except HTTPError as exc:
                with exc:
                    return exc.code, json.load(exc)

        viewer, operator = basic("observer:test-viewer"), basic("reviewer:test-operator")
        collector = "Bearer test-collector"
        try:
            self.assertEqual(request("/ready")[0], 200)
            self.assertEqual(request("/api/events")[0], 401)
            self.assertEqual(request("/api/ingest", viewer, event("denied"))[0], 403)
            self.assertEqual(request("/api/ingest", collector, [event("ok"), {"message": ""}]),
                             (202, {"queued": 1, "rejected": 1}))
            self.assertTrue(server.store.process_job())
            self.assertEqual(request("/api/events", collector)[0], 403)
            events = request("/api/events?page_size=10", viewer)[1]
            row = events["items"][0]
            self.assertNotIn("raw", row)
            self.assertEqual(request(f'/api/events/{row["id"]}/raw', viewer)[0], 403)
            self.assertEqual(request(f'/api/events/{row["id"]}/raw', operator)[0], 200)
            decision = {"status": "closed", "expected_status": "open", "expected_revision": 0, "actor": "imposter"}
            self.assertEqual(request("/api/incidents/1/review", viewer, decision)[0], 403)
            status, details = request("/api/incidents/1/review", operator, decision)
            self.assertEqual(status, 200)
            self.assertEqual(details["reviews"][0]["actor"], "reviewer")
            self.assertEqual(request("/api/reviews/export", viewer)[1]["items"][0]["status"], "closed")
            self.assertEqual(request("/api/quarantine", viewer)[0], 403)
            self.assertEqual(request("/api/events?page_size=10&cursor=invalid", viewer)[0], 400)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
            server.store.close()
