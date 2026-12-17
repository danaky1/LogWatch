import json
import tempfile
import threading
import unittest
import socket
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from logwatch.sandbox import SandboxStore as Store
from logwatch.core import normalize
from logwatch.sandbox import make_test_server as make_server
from logwatch.sandbox import make_test_demo_server as make_demo_server
from scripts.scenario import run


def event(number, seconds=0, message="Authentication failed", ip="192.0.2.1", service="web"):
    return dict(event_id=str(number), timestamp=(datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(),
                message=message, service=service, source_ip=ip)


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()

    def tearDown(self):
        self.store.close()

    def test_threshold_evidence_and_retry(self):
        records = [event(i) for i in range(7)]
        self.store.ingest(records[:4])
        self.assertEqual(self.store.incidents(), [])
        self.store.ingest(records[4:])
        self.assertEqual(self.store.ingest(records), {"accepted": 0, "duplicates": 7})
        incidents = self.store.incidents()
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["evidence_count"], 7)
        self.assertEqual(len(self.store.detail(incidents[0]["id"])["events"]), 7)

    def test_isolate_sources_services_and_windows(self):
        self.store.ingest([event(i, seconds=-180) for i in range(3)])
        self.store.ingest([event(i + 10) for i in range(3)])
        self.store.ingest([event(i + 20, ip="192.0.2.2") for i in range(4)])
        self.store.ingest([event(i + 30, service="other") for i in range(4)])
        self.assertEqual(self.store.incidents(), [])

    def test_late_arrival(self):
        self.store.ingest([event(i, seconds=i * 5 - 30) for i in range(4)])
        self.store.ingest([event(9, seconds=-25)])
        self.assertEqual(self.store.incidents()[0]["evidence_count"], 5)

    def test_other_classes_and_unknown(self):
        self.store.ingest([event(i, message="Access denied") for i in range(5)])
        self.store.ingest([event(20, message="Database connection failed")])
        self.store.ingest([event(30, message="Normal request")])
        self.assertEqual({i["type"] for i in self.store.incidents()}, {"forbidden_access", "database_unavailable"})
        self.assertEqual(len(self.store.events(category="unknown")), 1)

    def test_batch_is_atomic(self):
        with self.assertRaises(ValueError):
            self.store.ingest([event(1), {"message": ""}])
        self.assertEqual(self.store.events(), [])

    def test_normalize_docker_wrapper_and_ignore_label(self):
        original = event(1)
        parsed = normalize({"container_name": "web-1", "log": json.dumps(original)})
        self.assertEqual(parsed["event_id"], "1")
        self.assertIn("container_name", json.loads(parsed["raw"]))
        self.assertEqual(normalize({"message": "ordinary", "category": "authentication_failure"})["category"], "unknown")

    def test_normalize_postgresql_server_line_preserves_raw(self):
        timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        line_time = timestamp.replace("T", " ").removesuffix("+00:00")
        raw = {"service": "postgresql", "source": "stderr",
               "log": f"{line_time} UTC [42] 42P01 ERROR:  relation does not exist"}
        parsed = normalize(raw)
        self.assertEqual(parsed["level"], "ERROR")
        self.assertEqual(datetime.fromisoformat(parsed["timestamp"]), datetime.fromisoformat(timestamp))
        self.assertEqual(parsed["message"], "relation does not exist (SQLSTATE 42P01)")
        self.assertEqual(json.loads(parsed["raw"]), raw)
        fallback = normalize({**raw, "log": "PostgreSQL init process complete"})
        self.assertEqual(fallback["service"], "postgresql")
        self.assertEqual(fallback["message"], "PostgreSQL init process complete")

    def test_timestamp_and_unknown_source(self):
        with self.assertRaises(ValueError):
            normalize({"message": "test", "timestamp": "2026-01-01T12:00:00"})
        self.store.ingest([event(i, ip="unknown") for i in range(10)])
        self.assertEqual(self.store.incidents(), [])


class HTTPTests(unittest.TestCase):
    def test_real_workload_end_to_end(self):
        analyzer = make_server(port=0)
        demo = make_demo_server(port=0)
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (analyzer, demo)]
        for thread in threads:
            thread.start()
        # Reserve a non-listening TCP port to reproduce a real connection failure.
        unavailable = socket.socket()
        unavailable.bind(("127.0.0.1", 0))
        try:
            with patch.dict("os.environ", {"LOGWATCH_URL": f"http://127.0.0.1:{analyzer.server_port}",
                                           "DB_HOST": "127.0.0.1", "DB_PORT": str(unavailable.getsockname()[1])}), patch("builtins.print"), patch('demo.app.query_database', side_effect=ConnectionError('unavailable')):
                for scenario in ("normal", "brute-force", "access-denied", "database"):
                    run(f"http://127.0.0.1:{demo.server_port}", scenario)
            self.assertEqual(len(analyzer.store.events()), 27)
            incidents = analyzer.store.incidents()
            self.assertEqual({i["type"]: i["evidence_count"] for i in incidents},
                             {"brute_force": 7, "forbidden_access": 7, "database_unavailable": 3})
        finally:
            unavailable.close()
            for server in (demo, analyzer):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join()
            analyzer.store.close()
            demo.accounts.close()

    def test_ingestion_persistence_and_api(self):
        with tempfile.TemporaryDirectory() as directory:
            server = make_server(port=0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            try:
                request = Request(base + "/api/events", json.dumps([event(i) for i in range(5)]).encode(), {"Content-Type": "application/json"})
                with urlopen(request) as r:
                    self.assertEqual(json.load(r)["accepted"], 5)
                with urlopen(base + "/api/incidents") as r:
                    incident_id = json.load(r)[0]["id"]
                with urlopen(base + f"/api/incidents/{incident_id}") as r:
                    self.assertEqual(len(json.load(r)["events"]), 5)
                with urlopen(base + "/") as r:
                    self.assertIn("LogWatch", r.read().decode())
                with self.assertRaises(HTTPError) as error:
                    urlopen(Request(base + "/api/events", b'{bad', {"Content-Type": "application/json"}))
                self.assertEqual(error.exception.code, 400)
                error.exception.close()
            finally:
                server.shutdown()
                thread.join()
                server.server_close()
            reopened = server.store.reopen()
            self.assertEqual(reopened.incidents()[0]["evidence_count"], 5)
            reopened.close()
            server.store.close()


if __name__ == "__main__":
    unittest.main()
