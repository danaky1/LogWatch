import json
import unittest

from scripts.collect_corpus import nginx_context


class NginxLabelLinkTests(unittest.TestCase):
    def test_rejects_mismatched_event_ids_and_statuses(self):
        payload = {'event_id': 'proxy-1', 'app_event_id': 'app-1', 'status': '401',
                   'upstream_status': '401', 'method': 'GET', 'route': '/me'}

        def log(fields):
            return {'event_id': 'proxy-1', 'raw': json.dumps({'log': json.dumps(fields)})}

        self.assertEqual(nginx_context(log(payload), 'app-1', 401)['route'], '/me')
        for key in ('event_id', 'app_event_id', 'status', 'upstream_status'):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, 'does not match'):
                nginx_context(log({**payload, key: 'wrong'}), 'app-1', 401)
