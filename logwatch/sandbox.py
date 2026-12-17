"""Isolated PostgreSQL schemas for tests, benchmarks and offline incident replay.

An explicit LOGWATCH_TEST_POSTGRES_DSN is required. No runtime database fallback.
"""
import os
from uuid import uuid4

import psycopg
from psycopg import sql

from logwatch.postgres import PostgresStore


class SandboxStore(PostgresStore):
    def __init__(self, classifier=None):
        dsn = os.getenv("LOGWATCH_TEST_POSTGRES_DSN")
        if not dsn:
            raise ValueError("Set LOGWATCH_TEST_POSTGRES_DSN to a dedicated PostgreSQL database for tests/replay")
        schema = "lw_sandbox_" + uuid4().hex
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        self._dropped = False
        try:
            super().__init__(dsn, classifier, schema=schema)
            self.initialize()
        except BaseException:
            if hasattr(self, "db"):
                self.db.connection.close()
            with psycopg.connect(dsn, autocommit=True) as admin:
                admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
            raise

    def close(self):
        if self._dropped:
            return
        super().close()
        # Schema name is generated here and quoted as an identifier; public is never dropped.
        with psycopg.connect(self.dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(self.schema)))
        self._dropped = True


def make_test_server(*args, store=None, **kwargs):
    from logwatch.server import make_server
    fixture = store or SandboxStore(kwargs.get("classifier"))
    try:
        server = make_server(*args, store=fixture, **kwargs)
    except BaseException:
        if store is None:
            fixture.close()
        raise
    return server


def make_test_demo_server(*args, **kwargs):
    from demo.auth import Accounts
    from demo.app import make_demo_server
    fixture = SandboxStore()
    try:
        accounts = Accounts(fixture.dsn, schema=fixture.schema)
        accounts.close = fixture.close
        return make_demo_server(*args, accounts=accounts, **kwargs)
    except BaseException:
        fixture.close()
        raise
