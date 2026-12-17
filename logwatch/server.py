import json
import os
import re
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from logwatch.access import Access
from logwatch.core import ReviewConflict
from logwatch.postgres import PostgresStore, configured_dsn, psycopg
from logwatch.classification import RuleClassifier, load_classifier
from logwatch.telemetry import queue_metrics
from logwatch import __version__


def make_server(host="127.0.0.1", port=8080, classifier=None, *, access=None, postgres_dsn=None, store=None):
    access = access if access is not None else Access.from_environment()
    classifier = classifier or (store.classifier if store is not None else RuleClassifier())
    stale_after = int(os.getenv("LOGWATCH_SOURCE_STALE_SECONDS", "300"))
    if not 1 <= stale_after <= 31536000:
        raise ValueError("LOGWATCH_SOURCE_STALE_SECONDS must be 1..31536000")
    storage_errors = (psycopg.Error,)
    owns_store = store is None
    if store is None:
        store = PostgresStore(postgres_dsn or configured_dsn(), classifier)
    try:
        store.initialize()
    except BaseException:
        if owns_store:
            store.close()
        raise
    admin_store = store

    def session():
        return PostgresStore(admin_store.dsn, classifier, schema=admin_store.schema)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def reply(self, status, payload, content_type="application/json; charset=utf-8", headers=None):
            body = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def authorize(self, *roles, challenge=False):
            self.actor, self.role = access.identify(self.headers.get("Authorization", ""))
            if self.role in roles:
                return True
            headers = {"WWW-Authenticate": 'Basic realm="LogWatch", charset="UTF-8"'} if challenge and self.role is None else None
            self.reply(401 if self.role is None else 403, {"error": "Access denied"}, headers=headers)
            return False

        def do_GET(self):
            url = urlparse(self.path)
            path = url.path
            if path == "/health":
                return self.reply(200, {"status": "ok", "classifier": classifier.name, "version": __version__})
            if path == "/ready":
                try:
                    with session() as store:
                        ready = store.ready()
                except (*storage_errors, TypeError):
                    ready = False
                return self.reply(200 if ready else 503, {"status": "ready" if ready else "unavailable"})
            read_roles = ("operator",) if path.startswith("/api/quarantine") or path.endswith("/raw") else ("operator", "viewer")
            if not self.authorize(*read_roles, challenge=path == "/"):
                return
            if path == "/":
                return self.reply(200, Path(__file__).with_name("index.html").read_text(encoding="utf-8"), "text/html; charset=utf-8")
            try:
                args = {key: values[0] for key, values in parse_qs(url.query, max_num_fields=20).items()}
                with session() as store:
                    return self.get_data(path, args, store)
            except (ValueError, OverflowError, UnicodeError) as exc:
                return self.reply(400, {"error": str(exc)})
            except storage_errors:
                return self.reply(503, {"error": "Storage temporarily unavailable"})

        def get_data(self, path, args, store):
            if path == "/api/session":
                return self.reply(200, {"role": self.role, "user": self.actor})
            if path == "/api/metrics":
                metrics = store.metrics()
                seen = {row["service"] for row in metrics["sources"] if row["last_event_ts"] is not None}
                expected = os.getenv("LOGWATCH_EXPECTED_SOURCES", "").split(",")
                metrics["missing_sources"] = sorted({source.strip() for source in expected if source.strip()} - seen)
                metrics["stale_after_seconds"] = stale_after
                metrics["stale_sources"] = [row["service"] for row in metrics["sources"]
                                           if row["source_age_seconds"] is not None and row["source_age_seconds"] > stale_after]
                metrics["fluentd"] = queue_metrics(os.getenv("LOGWATCH_BUFFER_DIR"))
                return self.reply(200, metrics)
            if path == "/api/quarantine":
                return self.reply(200, store.quarantined())
            item = re.fullmatch(r"/api/(events|incidents|quarantine)/([0-9]{1,19})(/raw|/events)?", path)
            if item:
                kind, identifier, suffix = item.groups()
                identifier = int(identifier)
                if not 0 < identifier <= 9223372036854775807:
                    return self.reply(404, {"error": "Not found"})
                if kind == "events" and suffix == "/raw":
                    result = store.raw_event(identifier)
                elif kind == "quarantine" and not suffix:
                    result = store.quarantine_item(identifier)
                elif kind == "incidents" and suffix == "/events":
                    result = store.events(incident_id=identifier, summary=True, page_size=20, cursor=args.get("cursor", ""))
                elif kind == "incidents" and not suffix:
                    result = store.detail(identifier, summary=True)
                else:
                    result = None
                return self.reply(200 if result is not None else 404, result if result is not None else {"error": "Not found"})
            if path not in ("/api/events", "/api/incidents", "/api/reviews/export"):
                return self.reply(404, {"error": "Not found"})
            window = {name: parse_time(args[name]) if name in args else None for name in ("since", "until")}
            if window["since"] is not None and window["until"] is not None and window["since"] > window["until"]:
                raise ValueError("since is later than until")
            page_size = int(args["page_size"]) if "page_size" in args else None
            if page_size is not None and not 1 <= page_size <= 200:
                raise ValueError("page_size must be 1..200")
            pagination = {"page_size": page_size, "cursor": args.get("cursor", "")}
            if path == "/api/events":
                filters = {k: args.get(k, "") for k in ("category", "service", "query", "event_id", "level")}
                return self.reply(200, store.events(**filters, **window, **pagination,
                                                    summary=self.role == "viewer" or args.get("summary") == "1"))
            filters = {k: args.get(k, "") for k in ("status", "service", "severity")}
            if path == "/api/reviews/export":
                before = int(args.get("before", "0"))
                if not 0 <= before <= 9223372036854775807:
                    raise ValueError("Invalid before")
                return self.reply(200, store.export_reviews(**filters, **window, page_size=page_size or 200, before=before))
            return self.reply(200, store.incidents(**filters, **window, **pagination))

        def do_POST(self):
            review_route = re.fullmatch(r'/api/incidents/([0-9]{1,19})/review', self.path)
            assign_route = re.fullmatch(r'/api/incidents/([0-9]{1,19})/assign', self.path)
            retry_route = re.fullmatch(r'/api/quarantine/([0-9]{1,19})/retry', self.path)
            if self.path not in ("/api/events", "/api/ingest") and not review_route and not retry_route and not assign_route:
                return self.reply(404, {"error": "Not found"})
            roles = ("operator",) if review_route or retry_route or assign_route else ("collector",) if access.enabled else ("operator",)
            if not self.authorize(*roles):
                return
            if self.headers.get("Transfer-Encoding"):
                return self.reply(400, {"error": "Transfer-Encoding is not supported"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 1_000_000:
                    return self.reply(413, {"error": "Body must contain 1..1000000 bytes"})
                body = self.rfile.read(length)
                # Closing with an unread body can replace the 415 with a TCP reset.
                if self.headers.get_content_type() != "application/json":
                    return self.reply(415, {"error": "Content-Type must be application/json"})
                payload = json.loads(body)
                with session() as store:
                    if assign_route:
                        identifier = int(assign_route[1])
                        result = store.assign(identifier, payload, actor=self.actor) if 0 < identifier <= 9223372036854775807 else None
                        if result is None:
                            return self.reply(404, {"error": "Incident not found"})
                    elif review_route:
                        result = store.review(int(review_route[1]), payload, actor=self.actor, summary=True)
                        if result is None:
                            return self.reply(404, {'error': 'Incident not found'})
                    elif retry_route:
                        identifier = int(retry_route[1])
                        result = store.retry_quarantine(identifier, payload) if 0 < identifier <= 9223372036854775807 else None
                        if result is None:
                            return self.reply(404, {"error": "Quarantine item not found"})
                    else:
                        records = payload if isinstance(payload, list) else [payload]
                        if self.path == "/api/ingest":
                            return self.reply(202, store.enqueue(records))
                        result = store.ingest(records, partial=self.path == "/api/ingest")
            except ReviewConflict as exc:
                return self.reply(409, {'error': str(exc)})
            except TimeoutError:
                return self.reply(408, {"error": "Request body timed out"})
            except storage_errors:
                return self.reply(503, {"error": "Storage temporarily unavailable"})
            except (ValueError, RecursionError) as exc:
                if review_route or retry_route or assign_route:
                    return self.reply(400, {'error': str(exc)})
                return self.reply(400, {"error": "Invalid JSON event, fields or timestamp"})
            self.reply(200, result)

    server = ThreadingHTTPServer((host, port), Handler)
    server.store = admin_store
    return server


def parse_time(value):
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("A timezone is required")
    return timestamp.timestamp()


def classifier_from_environment():
    model_path = os.getenv("MODEL_PATH") or next((path for path in (
        Path("/models/model.json"), Path(__file__).resolve().parent.parent / "models/model.json") if path.is_file()), None)
    classifier = load_classifier(os.getenv("CLASSIFIER_MODE", "rules"), model_path)
    if os.getenv("LOGWATCH_POLICY_PATH"):
        from logwatch.policy import PolicyClassifier
        classifier = PolicyClassifier(classifier, os.environ["LOGWATCH_POLICY_PATH"])
    return classifier


if __name__ == "__main__":
    server = make_server(os.getenv("HOST", "127.0.0.1"), int(os.getenv("PORT", "8080")),
                         classifier_from_environment(),
                         postgres_dsn=os.getenv("LOGWATCH_POSTGRES_DSN"))
    print(f"LogWatch: http://{server.server_address[0]}:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if server.store is not None:
            server.store.close()
