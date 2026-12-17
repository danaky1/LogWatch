"""Boundary, randomized and concurrent regression checks."""
import json
import random
import threading
import unittest
from http.client import HTTPConnection
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from logwatch.sandbox import SandboxStore as Store
from logwatch.core import normalize
from logwatch.postgres import inventory
from logwatch.sandbox import make_test_server as make_server


def make_event(number, second=0, **extra):
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
    return {"event_id": str(number), "timestamp": (base + timedelta(seconds=second)).isoformat(),
            "message": "Authentication failed", "service": "edge", "source_ip": "192.0.2.1", **extra}


class EdgeTests(unittest.TestCase):
    def test_failed_correlation_rolls_back_entire_batch(self):
        store = Store()
        try:
            with patch.object(store, "_correlate", side_effect=RuntimeError("injected failure")):
                with self.assertRaises(RuntimeError):
                    store.ingest([make_event(1), make_event(2)])
            self.assertEqual(store.events(), [])
            self.assertEqual(store.incidents(), [])
        finally:
            store.close()

    def test_late_bridge_merges_incidents_and_preserves_evidence(self):
        store = Store()
        try:
            store.ingest([make_event(1, 0, message="Database connection failed"),
                          make_event(2, 120, message="Database connection failed")])
            self.assertEqual(len(store.incidents()), 2)
            store.ingest([make_event(3, 60, message="Database connection failed")])
            self.assertEqual(len(store.incidents()), 1)
            self.assertEqual(store.incidents()[0]["evidence_count"], 3)
            self.assertEqual(inventory(store)["events"], len(store.events(limit=10000)))
        finally:
            store.close()

    def test_source_named_dependency_does_not_bypass_isolation(self):
        store = Store()
        try:
            store.ingest([make_event(i) for i in range(4)])
            store.ingest([make_event(9, source_ip="dependency")])
            self.assertEqual(store.incidents(), [])
        finally:
            store.close()

    def test_exact_window_boundary(self):
        for end, expected in [(60, 1), (60.001, 0)]:
            store = Store()
            try:
                store.ingest([make_event(i, s) for i, s in enumerate([0, 10, 20, 30, end])])
                self.assertEqual(len(store.incidents()), expected)
            finally:
                store.close()

    def test_randomized_delivery_matches_sorted_delivery(self):
        randomizer = random.Random(42)
        for trial in range(30):
            seconds = sorted(randomizer.randrange(600) for _ in range(35))
            records = [make_event(i, s) for i, s in enumerate(seconds)]
            expected = None
            for shuffled in (False, True):
                store = Store()
                try:
                    order = records.copy()
                    if shuffled:
                        randomizer.shuffle(order)
                    store.ingest(order)
                    actual = sorted(sorted(e["event_id"] for e in store.detail(i["id"])["events"]) for i in store.incidents())
                    if expected is None:
                        expected = actual
                    else:
                        self.assertEqual(actual, expected, f"Delivery order affected trial {trial}")
                finally:
                    store.close()

    def test_parallel_retries_are_exactly_once(self):
        store = Store()
        try:
            records = [make_event(i) for i in range(40)]
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(store.ingest, [records] * 12))
            self.assertEqual(sum(r["accepted"] for r in results), 40)
            self.assertEqual(store.incidents()[0]["evidence_count"], 40)
            self.assertEqual(inventory(store)["events"], 40)
            self.assertEqual(inventory(store)["events"], len(store.events(limit=10000)))
        finally:
            store.close()

    def test_unicode_search(self):
        store = Store()
        try:
            store.ingest([make_event(1, message="ОШИБКА подключения")])
            self.assertEqual(len(store.events(query="ошибка")), 1)
            self.assertEqual(store.events(query="' OR 1=1 --"), [])
        finally:
            store.close()

    def test_invalid_unicode_is_validation_error(self):
        with self.assertRaises(ValueError):
            normalize(make_event(1, message="bad\ud800"))

    def test_out_of_range_timezone(self):
        with self.assertRaises(ValueError):
            normalize(make_event(1, timestamp="0001-01-01T00:00:00+23:00"))


class APIRobustnessTests(unittest.TestCase):
    def setUp(self):
        self.server = make_server(port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.server.store.close()

    def request(self, path, data=None, content_type="application/json"):
        req = Request(self.base + path, data, {"Content-Type": content_type})
        try:
            response = urlopen(req, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            return response.code, response.read()

    def test_giant_incident_id_returns_404(self):
        self.assertEqual(self.request("/api/incidents/" + "9" * 100)[0], 404)

    def test_malformed_payloads_do_not_break_server(self):
        for payload in [b"null", b"true", b"[]", b"[1]", b"{}", b"[" * 1100,
                        b'{"message":"bad\\ud800"}', b"\xff"]:
            with self.subTest(payload=payload[:40]):
                self.assertEqual(self.request("/api/events", payload)[0], 400)
        self.assertEqual(self.request("/health")[0], 200)

    def test_reject_non_json_media_type(self):
        self.assertEqual(self.request("/api/events", b'{"message":"test"}', "text/plain")[0], 415)

    def test_limits_and_unknown_routes(self):
        self.assertEqual(self.request("/missing")[0], 404)
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            connection.putrequest("POST", "/api/events")
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", "1000001")
            connection.endheaders()
            response = connection.getresponse()
            self.assertEqual(response.status, 413)
            response.read()
        finally:
            connection.close()
        self.assertEqual(self.request("/api/events", json.dumps([make_event(i) for i in range(501)]).encode())[0], 400)
        self.assertEqual(self.server.store.events(), [])


if __name__ == "__main__":
    unittest.main()
