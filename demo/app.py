"""Deliberately small application; credentials and routes are for the local stand."""
import json
import os
import socket
import psycopg
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from urllib.error import URLError
from urllib.request import Request, urlopen
from demo.auth import Accounts
from demo.log_formats import FORMATS, KNOWN_ROUTES


def query_database():
    import psycopg
    with psycopg.connect(host=os.getenv('DB_HOST', '127.0.0.1'), port=int(os.getenv('DB_PORT', '5432')),
                         user=os.getenv('DB_USER', 'demo'), password=os.getenv('DB_PASSWORD', 'local-demo-password'),
                         dbname=os.getenv('DB_NAME', 'demo'), connect_timeout=2,
                         options='-c statement_timeout=2000') as connection:
        return connection.execute('SELECT current_database(), 1 + 1').fetchone()


def emit(message, source_ip, level="INFO", **context):
    event = {"event_id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
             "service": "demo-app", "source_ip": source_ip, "level": level, "message": message, **context}
    print(json.dumps(event), flush=True)
    # Local mode only: Compose collects stdout through the Docker logging driver.
    endpoint = os.getenv("LOGWATCH_URL")
    if endpoint:
        try:
            request = Request(endpoint + "/api/events", json.dumps(event).encode(), {"Content-Type": "application/json"})
            with urlopen(request, timeout=3) as response:
                response.read()
        except (URLError, OSError) as exc:
            print(f"Local forwarding failed: {exc}", flush=True)
    return event['event_id']


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def reply(self, status, message, **extra):
        route = self.path.split('?', 1)[0]
        style = self.server.log_style
        peer = self.client_address[0]
        client = self.client_ip(peer)
        event_id = emit(FORMATS.get(style, {}).get(message, message), client,
                        'WARNING' if status >= 400 else 'INFO',
                        route=route if route in KNOWN_ROUTES else '/other',
                        method=self.command, http_status=status, log_style=style, transport_peer=peer)
        body = json.dumps(dict(status=status, message=message, **extra)).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-LogWatch-Event-ID', event_id)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def client_ip(self, peer):
        proxy = os.getenv('TRUSTED_PROXY_HOST')
        forwarded = self.headers.get_all('X-LogWatch-Client-IP') or []
        if not proxy or len(forwarded) != 1:
            return peer
        try:
            if any(peer == address[4][0] for address in socket.getaddrinfo(proxy, None, type=socket.SOCK_STREAM)):
                return str(ip_address(forwarded[0]))
        except (OSError, ValueError):
            pass
        return peer

    def token(self):
        value = self.headers.get('Authorization', '')
        return value[7:] if value.startswith('Bearer ') else ''

    def do_POST(self):
        try:
            return self.post_data()
        except psycopg.Error:
            return self.reply(503, 'Database connection failed')

    def post_data(self):
        if self.path not in ('/login', '/register', '/logout'):
            return self.reply(404, 'Resource not found')
        if self.path == '/logout':
            self.server.accounts.logout(self.token())
            return self.reply(200, 'Session revoked')
        if self.headers.get_content_type() != 'application/json':
            return self.reply(415, 'Content-Type must be application/json')
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 4096:
                return self.reply(413, 'Invalid body size')
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError()
            name, password = data.get('username'), data.get('password')
            if self.path == '/register':
                # Never accept a client-provided role.
                created = self.server.accounts.register(name, password)
                return self.reply(201 if created else 409, 'Account registered' if created else 'Account already exists')
            token = self.server.accounts.login(name, password)
            if token:
                return self.reply(200, 'User authentication successful', token=token, expires_in=3600)
            return self.reply(401, 'Authentication failed: invalid credentials')
        except (ValueError, UnicodeError, RecursionError):
            return self.reply(400, 'Invalid credentials payload')
        except TimeoutError:
            return self.reply(408, 'Request timed out')
        except psycopg.Error:
            return self.reply(503, 'Database connection failed')

    def do_GET(self):
        try:
            return self.get_data()
        except psycopg.Error:
            return self.reply(503, 'Database connection failed')

    def get_data(self):
        if self.path == "/login":
            return self.reply(405, 'Use POST /login with JSON credentials')
        elif self.path == "/admin":
            user = self.server.accounts.user(self.token())
            if not user or user['role'] != 'admin':
                return self.reply(403, 'Access denied to /admin')
            return self.reply(200, 'Admin access granted')
        elif self.path == '/me':
            user = self.server.accounts.user(self.token())
            return self.reply(200, 'Session valid', user=user) if user else self.reply(401, 'Session required')
        elif self.path == "/db":
            try:
                database, result = query_database()
                return self.reply(200, 'Database query completed successfully', database=database, result=result)
            except ImportError:
                return self.reply(500, 'Database driver is not installed')
            except OSError:
                return self.reply(503, 'Database connection failed')
            except Exception as exc:
                # Driver errors may contain credentials/DSNs: never send them to logs or clients.
                import psycopg
                if not isinstance(exc, psycopg.Error):
                    raise
                sqlstate = exc.sqlstate
                if sqlstate in (None, '57P01', '57P02', '57P03') or sqlstate.startswith('08'):
                    return self.reply(503, 'Database connection failed')
                return self.reply(502, 'Database query failed')
        elif self.path == "/":
            return self.reply(200, 'Normal request completed')
        else:
            return self.reply(404, 'Resource not found')

    def log_message(self, *_):
        pass  # Only structured application events are emitted to stdout.


def make_demo_server(host='127.0.0.1', port=8000, *, accounts=None):
    style = os.getenv('DEMO_LOG_STYLE', 'classic')
    if style != 'classic' and style not in FORMATS:
        raise ValueError('Unknown DEMO_LOG_STYLE')
    accounts = accounts if accounts is not None else Accounts()
    accounts.register('demo-user', os.getenv('DEMO_USER_PASSWORD', 'demo-user-password'))
    accounts.register('demo-admin', os.getenv('DEMO_ADMIN_PASSWORD', 'demo-admin-password'), role='admin')
    server = ThreadingHTTPServer((host, port), Handler)
    server.accounts = accounts
    server.log_style = style
    return server


if __name__ == "__main__":
    import psycopg  # Fail at startup if the required driver is missing.
    server = make_demo_server(os.getenv('HOST', '127.0.0.1'), int(os.getenv('PORT', '8000')))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        server.accounts.close()
