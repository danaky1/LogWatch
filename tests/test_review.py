from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from logwatch.classification import ContextClassifier, RuleClassifier, predict_event
from logwatch.sandbox import SandboxStore as Store
from logwatch.core import normalize
from logwatch.sandbox import make_test_server as make_server


def unavailable(second=0):
    return {'event_id': str(second), 'service': 'demo-app', 'message': 'Database connection failed',
            'timestamp': (datetime.now(timezone.utc) + timedelta(seconds=second)).isoformat()}


class ReviewTests(unittest.TestCase):
    def test_review_history_persists_and_rejects_stale_updates(self):
        with TemporaryDirectory() as folder:
            server = make_server(port=0)
            server.store.ingest([unavailable()])
            incident_id = server.store.incidents()[0]['id']
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = f'http://127.0.0.1:{server.server_port}/api/incidents/{incident_id}/review'

            def review(status, expected='open', revision=0, comment=''):
                payload = {'status': status, 'expected_status': expected, 'expected_revision': revision, 'comment': comment}
                return urlopen(Request(url, json.dumps(payload).encode(), {'Content-Type': 'application/json'}), timeout=4)

            try:
                with self.assertRaises(HTTPError) as error:
                    review('false_positive')
                self.assertEqual(error.exception.code, 400)
                error.exception.close()
                with review('confirmed', comment='Checked source') as response:
                    confirmed = json.load(response)
                with review('closed', 'confirmed', confirmed['review_revision']) as response:
                    closed = json.load(response)
                with review('open', 'closed', closed['review_revision']) as response:
                    reopened = json.load(response)
                self.assertEqual(reopened['status'], 'open')
                with self.assertRaises(HTTPError) as stale:
                    review('closed')
                self.assertEqual(stale.exception.code, 409)
                stale.exception.close()
                with review('false_positive', revision=reopened['review_revision'], comment='Scheduled exercise') as response:
                    self.assertEqual(json.load(response)['status'], 'false_positive')
            finally:
                server.shutdown()
                thread.join()
                server.server_close()

            store = server.store.reopen()
            try:
                detail = store.detail(incident_id)
                self.assertEqual(detail['status'], 'false_positive')
                self.assertEqual([r['status'] for r in detail['reviews']], ['false_positive', 'open', 'closed', 'confirmed'])
                self.assertEqual(len(detail['events']), 1)
            finally:
                store.close()
            server.store.close()

    def test_late_bridge_keeps_both_reviewed_incidents(self):
        store = Store()
        try:
            # Fix milliseconds for an inclusive 60 second bridge.
            origin = datetime.now(timezone.utc).replace(microsecond=0)
            def event(seconds):
                return {**unavailable(seconds), 'timestamp': (origin + timedelta(seconds=seconds)).isoformat()}

            store.ingest([event(0), event(120)])
            original = {row['id'] for row in store.incidents()}
            self.assertEqual(len(original), 2)
            for incident_id in original:
                store.review(incident_id, {'status': 'closed', 'expected_status': 'open', 'expected_revision': 0})
            store.ingest([event(60)])
            self.assertEqual({row['id'] for row in store.incidents()}, original)
            self.assertTrue(all(store.detail(incident_id)['reviews'] for incident_id in original))
        finally:
            store.close()


class ContextTests(unittest.TestCase):
    def test_distinguishes_equal_http_status_and_keeps_legacy_fallback(self):
        classifier = ContextClassifier(RuleClassifier())
        base = {'service': 'demo-app', 'message': 'Ambiguous response', 'http_status': 401}
        self.assertEqual(predict_event(classifier, normalize({**base, 'route': '/login', 'method': 'POST'}))['category'],
                         'authentication_failure')
        self.assertEqual(predict_event(classifier, normalize({**base, 'route': '/me', 'method': 'GET'}))['category'], 'normal')
        self.assertEqual(predict_event(classifier, normalize({**base, 'service': 'nginx', 'method': 'POST', 'route': '/login'}))['category'], 'unknown')
        self.assertEqual(predict_event(classifier, normalize({'message': 'Access denied', 'service': 'demo-app'}))['category'], 'access_denied')
