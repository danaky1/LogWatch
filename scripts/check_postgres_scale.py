"""Verify durable admission, rollback and incident correctness on an isolated Scale stack."""
import argparse
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

from scripts.benchmark_scale import BenchStack
from scripts.check_compose import compose_port, exchange, wait_for


CRASH = """import os,sys
from logwatch.postgres import PostgresStore
from logwatch.server import classifier_from_environment
with PostgresStore(os.environ['LOGWATCH_POSTGRES_DSN'], classifier_from_environment()) as store:
    save = store._save
    def interrupt(event):
        result = save(event)
        if event['service'] == sys.argv[1]:
            os._exit(71)
        return result
    store._save = interrupt
    while store.process_job():
        pass
"""

MIGRATION = """import json,os,sys,tempfile,sqlite3,time
from pathlib import Path
from datetime import datetime,timezone
from psycopg.conninfo import make_conninfo
from logwatch.classification import RuleClassifier
from logwatch.migrate_to_postgres import migrate
from logwatch.postgres import PostgresStore
with tempfile.TemporaryDirectory() as folder:
    path=Path(folder)/'legacy.sqlite3'
    now=time.time()
    stamp=datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(path) as source:
        source.executescript('''CREATE TABLE settings(key text PRIMARY KEY,value text);
        INSERT INTO settings VALUES ('classifier','rules-v1');
        CREATE TABLE events(id integer PRIMARY KEY,event_id text,timestamp text,ts real,service text,source_ip text,level text,message text,category text,raw text);
        CREATE TABLE incidents(id integer PRIMARY KEY,type text,service text,source_ip text,severity text,status text,start_ts real,end_ts real,evidence_count integer,reason text,sealed_ts real);
        CREATE TABLE evidence(incident_id integer,event_id integer);
        CREATE TABLE incident_reviews(id integer PRIMARY KEY,incident_id integer,previous_status text,status text,comment text,timestamp text,actor text);
        ''')
        source.execute('INSERT INTO events VALUES (1,?,?,?,?,?,?,?,?,?)',('fixture-1',stamp,now,'migration fixture','dependency','ERROR','Database connection failed','dependency_unavailable','{}'))
        source.execute('INSERT INTO incidents VALUES (1,?,?,?,?,?,?,?,?,?,?,?)',('database_unavailable','migration fixture','dependency','high','closed',now,now,1,'Fixture',now))
        source.execute('INSERT INTO evidence VALUES (1,1)')
        source.execute('INSERT INTO incident_reviews VALUES (1,1,?,?,?,?,?)',('open','closed','Fixture',stamp,'fixture'))
    dsn=make_conninfo(os.environ['LOGWATCH_POSTGRES_DSN'],dbname=sys.argv[1])
    with PostgresStore(dsn,RuleClassifier()) as target:
        result=migrate(path,target)
        assert result['events']==result['incidents']==result['evidence']==result['incident_reviews']==1
        assert target.detail(1)['reviews'][0]['actor']=='fixture'
        try: migrate(path,target)
        except ValueError as exc: assert str(exc)=='The destination must be empty'
        else: raise RuntimeError('Second import must be rejected')
        target.ingest([dict(event_id='fixture-2',service='migration fixture',message='Normal request')])
        assert {event['id'] for event in target.events()}=={1,2}
        print(json.dumps(result))
"""

CONTEXT_MODEL = """import json,os,sys
from psycopg.conninfo import make_conninfo
from logwatch.classification import load_classifier
from logwatch.postgres import PostgresStore
dsn = make_conninfo(os.environ['LOGWATCH_POSTGRES_DSN'], dbname=sys.argv[1])
classifier = load_classifier('contextual', '/app/models/model.json')
with PostgresStore(dsn, classifier) as store:
    store.initialize()
    store.enqueue([dict(event_id='model-probe',service='demo-app',method='GET',route='/new',http_status=403,
                        message='Access denied to /admin')])
    assert not store.events()
    assert store.process_job()
    event, = store.events()
    assert event['decision_source'] == 'ml_fallback' and event['category'] == 'access_denied'
    assert event['model_version'] == classifier.model.name and event['model_threshold'] == classifier.model.threshold
    print(json.dumps({'classifier':classifier.name,'category':event['category']}))
"""


def verify_in_database(stack, prefix, code):
    database = prefix + "_" + uuid4().hex[:16]
    stack.compose("exec", "-T", "storage", "createdb", "-U", "logwatch", database)
    return json.loads(stack.compose("exec", "-T", "analyzer", "python", "-c", code, database))


PRODUCT = """import json,os,sys,tempfile
from pathlib import Path
from psycopg.conninfo import make_conninfo
from logwatch.classification import RuleClassifier
from logwatch.policy import PolicyClassifier
from logwatch.postgres import PostgresStore
from logwatch.upgrade import activate
dsn = make_conninfo(os.environ['LOGWATCH_POSTGRES_DSN'], dbname=sys.argv[1])
with PostgresStore(dsn, RuleClassifier()) as store:
    store.initialize()
    store.notifications_enabled=True
    store.enqueue([dict(event_id='product-'+str(i),service='web',source_ip='192.0.2.1',message='Authentication failed') for i in range(5)])
    assert store.process_job()
    incident, = store.incidents()
    assigned = store.assign(incident['id'],dict(assignee='Alice',expected_revision=0),actor='operator')
    assert assigned['assignee']=='Alice'
    job = store.claim_notification()
    assert job is not None and store.claim_notification() is None
    store.finish_notification(job)
    assert store.notification_metrics()['delivered']==1
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'policy.json'
        path.write_text(json.dumps(dict(version=1,rules=dict(authentication_failure=dict(threshold=2)))))
        policy=PolicyClassifier(RuleClassifier(),path)
        assert activate(store,policy,'rules-v1',apply=True,queued=True)['changed']
        with PostgresStore(dsn,policy) as updated:
            updated.initialize()
            updated.ingest([dict(event_id='updated-'+str(i),service='web',source_ip='192.0.2.1',message='Authentication failed') for i in range(2)])
            assert len(updated.incidents())==2
            assert updated.detail(incident['id'])['evidence_count']==5
            assert updated.detail(incident['id'])['assignee']=='Alice'
print(json.dumps(dict(assignment=True,notification_outbox=True,policy_upgrade=True)))
"""


def check(stack):
    base = datetime.now(timezone.utc) - timedelta(minutes=2)
    run = "scale-check-" + uuid4().hex[:12]

    def event(identifier, second, *, address="192.0.2.1", message="Authentication failed", **context):
        return {"event_id": run + identifier, "service": run, "source_ip": address,
                "timestamp": (base + timedelta(seconds=second)).isoformat(), "message": message, **context}

    def events(**args):
        return stack.request("/api/events?" + urlencode(args))

    def incidents():
        return stack.request("/api/incidents?" + urlencode({"service": run}))

    # Confirm a real Nginx/application event goes through Fluentd's existing output configuration.
    nginx = compose_port(stack.compose, "nginx", 80)
    status, headers, _ = exchange(nginx + "/")
    if status != 200:
        raise RuntimeError(f"Nginx demo returned HTTP {status}")
    wait_for(lambda: events(event_id=headers["X-LogWatch-Event-ID"]))
    wait_for(lambda: not stack.request("/api/metrics")["postgres_queue"]["pending_jobs"])

    late_auth = [event(f"-{i}", i * 4) for i in (0, 3, 5, 6, 1)]
    another_client = [event(f"-peer-{i}", i, address="192.0.2.2") for i in range(4)]
    before_outage = [event("-outage", 5, message="Database connection failed"),
                     event("-new-outage", 35, message="Database connection failed")]
    recovery = event("-recovery", 25, message="Database query completed successfully", method="GET", route="/db", http_status=200)
    for row in (*before_outage, recovery):
        row["service"] = "demo-app"
    stale = event("-invalid", -172800)
    stack.compose("stop", "worker")
    try:
        admission = stack.request("/api/ingest", [*late_auth, *another_client, late_auth[0], stale], 202, write=True)
        if admission != {"queued": 10, "rejected": 1} or events(service=run):
            raise RuntimeError(f"Unexpected admission with stopped workers: {admission}")
        queued = stack.request("/api/metrics")["postgres_queue"]
        rc = subprocess.run([*stack.command, "exec", "-T", "analyzer", "python", "-c", CRASH, run],
                            env=stack.env, timeout=30, check=False).returncode
        if rc != 71 or events(service=run) or stack.request("/api/metrics")["postgres_queue"]["pending_events"] < 10:
            raise RuntimeError("The interrupted transaction should leave the job in the queue and no saved events")
    finally:
        stack.compose("start", "worker")
    wait_for(lambda: len(events(service=run)) == 9)
    cards = incidents()
    if len(cards) != 1 or cards[0]["evidence_count"] != 5 or cards[0]["source_ip"] != "192.0.2.1":
        raise RuntimeError(f"Late events, duplicates or distinct clients were correlated incorrectly: {cards}")
    inserted = stack.request("/api/incidents/" + str(cards[0]["id"]))
    if {entry["event_id"] for entry in inserted["events"]} != {entry["event_id"] for entry in late_auth}:
        raise RuntimeError("The incident doesn't contain the five original rows")
    stats = stack.request("/api/metrics")
    source = next(row for row in stats["sources"] if row["service"] == run)
    if [source[field] for field in ("accepted", "duplicates", "rejected")] != [9, 1, 1]:
        raise RuntimeError(f"Inconsistent source counters: {source}")
    quarantine = next(row for row in stack.request("/api/quarantine") if row["service"] == run)
    corrected = {**stale, "timestamp": base.isoformat(), "message": "Штатная запись"}
    stack.request(f"/api/quarantine/{quarantine['id']}/retry", corrected)
    if len(events(service=run, query="ШТАТНАЯ")) != 1:
        raise RuntimeError("The corrected record could not be found")
    review = {"status": "closed", "expected_status": "open", "expected_revision": 0, "comment": "Scale regression"}
    result = stack.request(f"/api/incidents/{cards[0]['id']}/review", review)
    if result["status"] != "closed" or result["reviews"][0]["comment"] != review["comment"]:
        raise RuntimeError("The review wasn't stored")

    stack.request("/api/ingest", before_outage, 202, write=True)
    wait_for(lambda: events(event_id=before_outage[-1]["event_id"]))
    stack.request("/api/ingest", recovery, 202, write=True)
    wait_for(lambda: events(event_id=recovery["event_id"]))
    reliability = stack.request("/api/incidents?service=demo-app")
    earlier = next((row for row in reliability if row["recovered_ts"] == (base + timedelta(seconds=25)).timestamp()), None)
    later = next((row for row in reliability if earlier and row["previous_incident_id"] == earlier["id"] and
                  row["start_ts"] == (base + timedelta(seconds=35)).timestamp()), None)
    if earlier is None or later is None or earlier["evidence_count"] != 1 or later["evidence_count"] != 1:
        raise RuntimeError(f"A late recovery must split its two outage events: {reliability}")
    return {"fluentd_delivered": True, "accepted_while_workers_stopped": queued["pending_events"],
            "rollback_after_worker_crash": True, "unique_events": 9, "duplicates": 1, "quarantine_retried": 1,
            "evidence_for_out_of_order_login": 5, "isolated_second_client": True,
            "operator_review": True, "late_recovery_split": True,
            "sqlite_migration": verify_in_database(stack, "migrationcheck", MIGRATION),
            "product": verify_in_database(stack, "productcheck", PRODUCT),
            "worker_ml": verify_in_database(stack, "modelcheck", CONTEXT_MODEL)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.project in ("", "logwatch"):
        parser.error("Use an isolated Compose project")
    result = json.dumps(check(BenchStack(args.project)), indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result + "\n", encoding="utf-8")
    print(result)


if __name__ == "__main__":
    main()
