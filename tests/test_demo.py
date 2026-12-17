import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from logwatch.sandbox import make_test_demo_server as make_demo_server
from demo.auth import Accounts


class DemoTests(unittest.TestCase):
    def setUp(self):
        self.server = make_demo_server(port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.logs = patch('demo.app.emit').start()

    def tearDown(self):
        patch.stopall()
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.server.accounts.close()

    def request(self, route, data=None, token=None):
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        request = Request(f'http://127.0.0.1:{self.server.server_port}' + route,
                          json.dumps(data).encode() if data is not None else None, headers)
        try:
            response = urlopen(request, timeout=5)
        except HTTPError as exc:
            response = exc
        with response:
            return response.code, json.load(response)

    def test_real_login_roles_logout_and_no_secrets_in_logs(self):
        self.assertEqual(self.request('/login', {'username': 'demo-user', 'password': 'incorrect'})[0], 401)
        status, login = self.request('/login', {'username': 'demo-user', 'password': 'demo-user-password'})
        self.assertEqual(status, 200)
        token = login['token']
        self.assertEqual(self.request('/me', token=token)[1]['user']['name'], 'demo-user')
        self.assertEqual(self.request('/admin', token=token)[0], 403)
        _, admin = self.request('/login', {'username': 'demo-admin', 'password': 'demo-admin-password'})
        self.assertEqual(self.request('/admin', token=admin['token'])[0], 200)
        self.request('/logout', {}, token)
        self.assertEqual(self.request('/me', token=token)[0], 401)
        log_text = str(self.logs.call_args_list)
        for secret in ('demo-user-password', 'demo-admin-password', token, admin['token']):
            self.assertNotIn(secret, log_text)

    def test_register_cannot_escalate_role(self):
        data = {'username': 'new-user', 'password': 'new-password-123', 'role': 'admin'}
        self.assertEqual(self.request('/register', data)[0], 201)
        self.assertEqual(self.request('/register', data)[0], 409)
        _, login = self.request('/login', data)
        self.assertEqual(self.request('/admin', token=login['token'])[0], 403)
        self.assertEqual(self.request('/register', {'username': 'bad', 'password': 'short'})[0], 400)

    def test_query_success_and_failure(self):
        with patch('demo.app.query_database', return_value=('demo', 2)):
            self.assertEqual(self.request('/db')[1]['result'], 2)
        with patch('demo.app.query_database', side_effect=ConnectionError('secret DSN')):
            self.assertEqual(self.request('/db')[0], 503)
        self.assertNotIn('secret DSN', str(self.logs.call_args_list))

    def test_password_storage_expiry_and_persistence(self):
        from logwatch.sandbox import SandboxStore
        fixture = SandboxStore()
        try:
            accounts = Accounts(fixture.dsn, schema=fixture.schema)
            accounts.register('example', 'test-password-123')
            token = accounts.login('example', 'test-password-123')
            with accounts.connect() as connection:
                self.assertNotIn('test-password-123', str(connection.execute('SELECT * FROM demo_users').fetchall()))
                self.assertNotIn(token, str(connection.execute('SELECT * FROM demo_sessions').fetchall()))
            accounts.close()
            accounts = Accounts(fixture.dsn, schema=fixture.schema)
            self.assertIsNotNone(accounts.user(token))
            with accounts.connect() as connection:
                connection.execute('UPDATE demo_sessions SET expires=0')
            self.assertIsNone(accounts.user(token))
            accounts.close()
        finally:
            fixture.close()
