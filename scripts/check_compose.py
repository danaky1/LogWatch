"""Verify log delivery, recovery and restore in a dedicated local Compose project."""
import argparse
import base64
import json
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4
from scripts.client import settings


EMIT = """import json,sys
for event in json.load(sys.stdin):
    print(json.dumps(event), flush=True)
"""

CLIENT = """import json
from time import sleep
from urllib.request import Request, urlopen
from urllib.error import HTTPError
result=[]
for _ in range(5):
    request=Request('http://nginx/login',data=b'{"username":"smoke-test-user","password":"intentionally-invalid"}',
        headers={'Content-Type':'application/json','X-LogWatch-Client-IP':'192.0.2.200'})
    try:
        urlopen(request,timeout=5).close()
        raise RuntimeError('Expected test credentials to be rejected')
    except HTTPError as exc:
        if exc.code!=401:
            raise
        result.append(exc.headers['X-LogWatch-Event-ID'])
        exc.close()
print(json.dumps(result))
sleep(2)
"""

VERIFY_RESTORE = """import json,os,sys
from threading import Thread
from urllib.request import urlopen
from psycopg.conninfo import make_conninfo
from logwatch.access import Access
from logwatch.postgres import inventory
from logwatch.server import make_server,classifier_from_environment
server=make_server(port=0,postgres_dsn=make_conninfo(os.environ['LOGWATCH_POSTGRES_DSN'],dbname=sys.argv[1]),classifier=classifier_from_environment(),access=Access())
thread=Thread(target=server.serve_forever)
thread.start()
try:
    base=f'http://127.0.0.1:{server.server_port}'
    with urlopen(base+'/ready',timeout=5) as response:
        assert json.load(response)['status']=='ready'
    with urlopen(base+'/api/incidents?page_size=10',timeout=5) as response:
        assert json.load(response)['items']
    print(json.dumps(inventory(server.store)))
finally:
    server.shutdown()
    thread.join()
    server.server_close()
    server.store.close()
"""


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def exchange(url, payload=None, auth="", headers=None):
    body = json.dumps(payload).encode() if payload is not None else None
    fields = {"Authorization": auth, "Content-Type": "application/json", **(headers or {})}
    try:
        response = urlopen(Request(url, data=body, headers=fields), timeout=5)
    except HTTPError as exc:
        response = exc
    with response:
        payload = response.read()
        return response.status, response.headers, json.loads(payload) if "application/json" in response.headers.get("Content-Type", "") else payload


def wait_for(check, seconds=40):
    until = monotonic() + seconds
    while monotonic() < until:
        try:
            value = check()
            if value:
                return value
        except (URLError, ConnectionError, TimeoutError):
            pass
        sleep(0.25)
    raise RuntimeError(f"No result in {seconds}s")


def compose_port(compose, service, port):
    published = compose("port", service, str(port)).strip()
    if not published.startswith("127.0.0.1:"):
        raise RuntimeError(f"Expected {service} to be published only on localhost")
    return "http://" + published


def check(compose, *, project, overlays=()):
    analyzer = compose_port(compose, "analyzer", 8080)
    demo = compose_port(compose, "demo-app", 8000)
    nginx = compose_port(compose, "nginx", 80)
    values = settings()
    password = values.get("LOGWATCH_OPERATOR_PASSWORD")
    operator = basic(values.get("LOGWATCH_OPERATOR_USER", "operator"), password) if password else ""
    token = values.get("LOGWATCH_COLLECTOR_TOKEN")
    collector = "Bearer " + token if token else ""
    run = uuid4().hex

    def api(path, payload=None, auth=operator):
        status, _, value = exchange(analyzer + path, payload, auth)
        if status != 200:
            raise RuntimeError(f"{path}: HTTP {status} {value}")
        return value

    def events(**filters):
        return api("/api/events?" + urlencode(filters))

    def linked(identifier):
        rows = events(event_id=identifier)
        return rows[0] if rows else None

    def points(ids):
        rows = [linked(identifier) for identifier in ids]
        return rows if all(rows) else None

    wait_for(lambda: api("/ready")["status"] == "ready")
    health = api("/health")
    status, _, _ = exchange(nginx + "/db")
    if status != 200:
        raise RuntimeError("Initial DB query did not succeed")

    with ThreadPoolExecutor(max_workers=2) as pool:
        probes = [pool.submit(compose, "run", "--rm", "--no-deps", "-T", "demo-app", "python", "-c", CLIENT) for _ in range(2)]
        batches = [json.loads(probe.result()) for probe in probes]
    source_ips = []
    for batch in batches:
        rows = wait_for(lambda: points(batch))
        ip = rows[0]["source_ip"]
        if ip == "192.0.2.200" or any(row["source_ip"] != ip or row["transport_peer"] == ip for row in rows):
            raise RuntimeError("Proxy source attribution failed")
        incidents = wait_for(lambda: [i for i in api("/api/incidents") if i["type"] == "brute_force" and i["source_ip"] == ip])
        evidence = api(f"/api/incidents/{incidents[0]['id']}")["events"]
        if not set(batch) <= {row["event_id"] for row in evidence}:
            raise RuntimeError("Expected app evidence in its own incident")
        source_ips.append(ip)
    if len(set(source_ips)) != 2:
        raise RuntimeError("Docker assigned the same IP to the two client probes")
    event_ids = set(batches[0] + batches[1])
    def proxy_rows():
        rows = [row for row in events(service="nginx") if row["app_event_id"] in event_ids]
        return rows if len(rows) == 10 else None
    proxy = wait_for(proxy_rows)
    if any(row["decision_reason"] != "linked_application_event" for row in proxy):
        raise RuntimeError("Proxy/application evidence was counted twice or linked incorrectly")

    status, headers, _ = exchange(demo + "/", headers={"X-LogWatch-Client-IP": "192.0.2.200"})
    direct = wait_for(lambda: linked(headers["X-LogWatch-Event-ID"]))
    if status != 200 or direct["source_ip"] != direct["transport_peer"] or direct["source_ip"] == "192.0.2.200":
        raise RuntimeError("A direct client must not control its logged IP")

    try:
        compose("stop", "db")
        status, headers, _ = exchange(nginx + "/db")
        if status != 503:
            raise RuntimeError(f"Expected service unavailable with DB stopped, got {status}")
        failed = wait_for(lambda: linked(headers["X-LogWatch-Event-ID"]))
        detected = wait_for(lambda: [row for row in api("/api/incidents") if row["type"] == "database_unavailable"
                                     and row["start_ts"] <= failed["ts"] <= row["end_ts"]])[0]
        review = {"status": "closed", "expected_status": "open", "expected_revision": 0, "comment": "Compose smoke check"}
        api(f"/api/incidents/{detected['id']}/review", review)
    finally:
        compose("start", "db")

    def database_ready():
        try:
            return "accepting connections" in compose("exec", "-T", "db", "pg_isready", "-h", "db", "-U", "demo")
        except subprocess.CalledProcessError:
            return False

    wait_for(database_ready)
    if exchange(nginx + "/db")[0] != 200:
        raise RuntimeError("The application did not recover when PostgreSQL became ready")
    wait_for(lambda: api(f"/api/incidents/{detected['id']}")["recovered_ts"] is not None)

    stale = {"event_id": run + "-stale", "service": run, "message": "Stale sample",
             "timestamp": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()}
    records = [{"event_id": f"{run}-{index}", "service": run, "message": f"Delivery check {index}"} for index in range(45)]
    code = "import json;from logwatch.telemetry import queue_metrics;print(json.dumps(queue_metrics('/collector-buffer')))"
    try:
        compose("stop", "analyzer")
        compose("run", "--rm", "--no-deps", "-T", "demo-app", "python", "-u", "-c", EMIT,
                source=json.dumps([*records, stale, records[0]]))
        queued = json.loads(compose("run", "--rm", "--no-deps", "-T", "analyzer", "python", "-c", code))
        if not queued or queued["bytes"] == 0:
            raise RuntimeError("The Fluentd outage buffer stayed empty")
        compose("restart", "collector")
    finally:
        compose("start", "analyzer")
    wait_for(lambda: exchange(analyzer + "/ready")[0] == 200)
    arrived = wait_for(lambda: values if len(values := events(service=run)) == len(records) else None)
    metrics = api("/api/metrics")
    disposition = next(item for item in metrics["sources"] if item["service"] == run)
    if tuple(disposition[key] for key in ("accepted", "duplicates", "rejected")) != (45, 1, 1):
        raise RuntimeError(f"Unexpected delivery counts: {disposition}")
    rejected = next(row for row in api("/api/quarantine") if row["service"] == run)
    api(f"/api/quarantine/{rejected['id']}/retry", {**stale, "timestamp": datetime.now(timezone.utc).isoformat()})

    postgres = events(service="postgresql")
    native = next(row for row in postgres if row["event_id"].startswith("native:") and row["timestamp_source"] == "source")
    if api("/api/events", json.loads(native["raw"]), collector)["duplicates"] != 1:
        raise RuntimeError("A replay of a native PostgreSQL log was inserted again")
    from scripts.postgres_maintenance import Tools
    restored_database = "restorecheck_" + uuid4().hex[:16]
    tools = Tools(project, overlays)
    with tempfile.TemporaryDirectory() as folder:
        archive = Path(folder) / "snapshot.dump"
        tools.backup(values.get("LOGWATCH_ANALYSIS_DATABASE", "logwatch"), archive)
        tools.restore(archive, restored_database)
    backup = json.loads(compose("exec", "-T", "analyzer", "python", "-c", VERIFY_RESTORE, restored_database))
    return {"classifier": health["classifier"], "client_ips": source_ips, "linked_proxy_rows": len(proxy),
            "database_incident_id": detected["id"], "queue_while_analyzer_stopped": queued,
            "queue_after_recovery": metrics["fluentd"], "recovered_rows": len(arrived), "rejected": disposition["rejected"],
            "duplicates": disposition["duplicates"], "restore_counts": backup}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, help="Name of an already running isolated Compose project")
    parser.add_argument("--extra-compose", action="append", default=[])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.project in ("", "logwatch"):
        parser.error("Use an isolated Compose project")
    command = ["docker", "compose", "-p", args.project, "-f", "compose.yaml"]
    for file in args.extra_compose:
        command.extend(["-f", file])

    def compose(*arguments, source=None):
        return subprocess.run([*command, *arguments], input=source, text=True, stdout=subprocess.PIPE,
                              check=True, timeout=90).stdout

    result = json.dumps(check(compose, project=args.project, overlays=args.extra_compose), indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result + "\n", encoding="utf-8")
    print(result)


if __name__ == "__main__":
    main()
