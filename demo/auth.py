import hashlib
import hmac
import secrets
import os

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
import time


class Accounts:
    def __init__(self, dsn=None, *, schema=None):
        self.dsn = dsn or os.getenv('DEMO_AUTH_POSTGRES_DSN') or make_conninfo(
            host=os.getenv('DB_HOST','127.0.0.1'), port=os.getenv('DB_PORT','5432'),
            user=os.getenv('DB_USER','demo'), password=os.getenv('DB_PASSWORD','local-demo-password'),
            dbname=os.getenv('DB_NAME','demo'))
        self.schema = schema
        with self.connect() as connection:
            connection.execute('CREATE TABLE IF NOT EXISTS demo_users(name text PRIMARY KEY,salt bytea NOT NULL,hash bytea NOT NULL,role text NOT NULL)')
            connection.execute('CREATE TABLE IF NOT EXISTS demo_sessions(token text PRIMARY KEY,name text NOT NULL REFERENCES demo_users(name),expires double precision NOT NULL)')

    def connect(self):
        connection = psycopg.connect(self.dsn, connect_timeout=2, options='-c statement_timeout=2000')
        if self.schema:
            connection.execute(sql.SQL('SET search_path TO {}').format(sql.Identifier(self.schema)))
        return connection

    def register(self, name, password, role="user"):
        if not isinstance(name, str) or not 3 <= len(name) <= 64 or not name.isascii() or not all(c.isalnum() or c in '_-' for c in name):
            raise ValueError("Invalid username")
        if not isinstance(password, str) or not 10 <= len(password) <= 128:
            raise ValueError("Password must contain 10..128 characters")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200000)
        with self.connect() as connection:
            return bool(connection.execute('INSERT INTO demo_users VALUES (%s,%s,%s,%s) ON CONFLICT(name) DO NOTHING',
                                           (name, salt, digest, role)).rowcount)

    def login(self, name, password):
        if not isinstance(name, str) or not isinstance(password, str) or len(password) > 128:
            return None
        with self.connect() as connection:
            row = connection.execute('SELECT salt,hash FROM demo_users WHERE name=%s', (name,)).fetchone()
        salt, expected = row if row else (b'\0' * 16, b'\0' * 32)
        actual = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200000)
        if not hmac.compare_digest(actual, expected) or row is None:
            return None
        token = secrets.token_urlsafe(32)
        with self.connect() as connection:
            connection.execute('DELETE FROM demo_sessions WHERE expires<=%s', (time.time(),))
            connection.execute('INSERT INTO demo_sessions VALUES (%s,%s,%s)', (self.digest(token), name, time.time()+3600))
        return token

    @staticmethod
    def digest(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def user(self, token):
        with self.connect() as connection:
            row = connection.execute('SELECT demo_users.name,demo_users.role FROM demo_sessions JOIN demo_users USING(name) WHERE token=%s AND expires>%s', (self.digest(token), time.time())).fetchone()
        return dict(name=row[0], role=row[1]) if row else None

    def logout(self, token):
        with self.connect() as connection:
            connection.execute('DELETE FROM demo_sessions WHERE token=%s', (self.digest(token),))

    def close(self):
        pass  # Each operation owns and closes its PostgreSQL connection.
