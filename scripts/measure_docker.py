"""Measure local Docker delivery, persisted recovery and database-incident latency."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import subprocess
import time
from urllib.request import urlopen
from uuid import uuid4

from scripts.check_demo import request_with_ids
from scripts.check_sources import events
from scripts.client import analyzer_request


BASE = 'http://127.0.0.1:8080'
POLL_INTERVAL = 0.1
EMITTER = '''
from datetime import datetime, timezone
import json
import sys
import time

service, count, retries = sys.argv[1:]
records = [dict(service=service, event_id=f'{service}-{i}', message='Delivery benchmark normal event',
                timestamp=datetime.now(timezone.utc).isoformat()) for i in range(int(count))]
for record in records + records[:int(retries)]:
    print(json.dumps(record), flush=True)
print(json.dumps(dict(service=service, event_id=f'{service}-barrier', message='Delivery benchmark completion')), flush=True)
time.sleep(0.5)
'''


def api(path):
    with urlopen(analyzer_request(path, BASE), timeout=3) as response:
        return json.load(response)


def compose(*args):
    subprocess.run(['docker', 'compose', *args], check=True, timeout=90)


def wait_for(probe, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        item = probe()
        if item:
            return item
        time.sleep(POLL_INTERVAL)
    raise RuntimeError('Timed out waiting for the expected state')


def analyzer_ready():
    try:
        return api('/health').get('status') == 'ok'
    except OSError:
        return False


def emit(service, count, retries):
    subprocess.run(['docker', 'compose', 'run', '--rm', '--no-deps', '-T', 'demo-app',
                    'python', '-u', '-c', EMITTER, service, str(count), str(retries)],
                   stdout=subprocess.DEVNULL, check=True, timeout=60)


def check_delivery(service, count, retries, started):
    wait_for(lambda: events(service=service, event_id=f'{service}-barrier'))
    barrier_seconds = time.monotonic() - started

    def read(index):
        target = f'{service}-{index}'
        return sum(row['event_id'] == target for row in events(service=service, event_id=target))

    with ThreadPoolExecutor(max_workers=6) as pool:
        counts = list(pool.map(read, range(count)))
    return {'service': service, 'unique_events_sent': count, 'deliberate_replays': retries,
            'unique_events_stored': sum(count > 0 for count in counts), 'missing': counts.count(0),
            'duplicate_rows': sum(max(count - 1, 0) for count in counts),
            'elapsed_to_barrier_api_seconds': round(barrier_seconds, 3)}


def delivery_run(count, outage):
    service = 'benchmark-' + uuid4().hex[:12]
    retries = min(count, 20)
    if outage:
        started = time.monotonic()
        try:
            compose('stop', 'analyzer')
            emit(service, count, retries)
            time.sleep(2)
            compose('restart', 'collector')
        finally:
            compose('start', 'analyzer')
        wait_for(analyzer_ready)
    else:
        started = time.monotonic()
        emit(service, count, retries)
    return check_delivery(service, count, retries, started)


def database_latency():
    existing = {row['id'] for row in api('/api/incidents')}
    try:
        compose('stop', 'db')
        before = time.monotonic()
        request_start = datetime.now(timezone.utc)
        status, _, event_id, proxy_id = request_with_ids('/db', via_proxy=True)
        after_response = time.monotonic()
        response_time = datetime.now(timezone.utc)
        if status != 503 or not event_id or not proxy_id:
            raise RuntimeError('Expected the demo application to report database unavailability')

        def find_linked_incident():
            for incident in api('/api/incidents'):
                if incident['type'] != 'database_unavailable' or incident['service'] != 'demo-app':
                    continue
                detail = api(f"/api/incidents/{incident['id']}")
                if any(event['event_id'] == event_id for event in detail['events']):
                    return detail
            return None

        detail = wait_for(find_linked_incident)
        observed = time.monotonic()
        observed_time = datetime.now(timezone.utc)
        event = next(event for event in detail['events'] if event['event_id'] == event_id)
        event_time = datetime.fromisoformat(event['timestamp'])
        aligned = request_start <= event_time <= response_time
        return {'incident_id': detail['id'], 'event_id': event_id, 'proxy_event_id': proxy_id,
                'new_card': detail['id'] not in existing,
                'request_to_api_seconds': round(observed - before, 3),
                'response_to_api_seconds': round(observed - after_response, 3),
                'event_timestamp_to_api_seconds': round((observed_time - event_time).total_seconds(), 3) if aligned else None,
                'host_and_event_time_consistent': aligned, 'poll_interval_seconds': POLL_INTERVAL}
    finally:
        compose('up', '-d', '--no-deps', '--wait', '--wait-timeout', '30', 'db')
        status, payload, _, _ = request_with_ids('/db', via_proxy=True)
        if status != 200 or payload.get('result') != 2:
            raise RuntimeError('PostgreSQL did not recover through Nginx')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--load', type=int, default=300)
    parser.add_argument('--output', type=Path, default=Path('data/experiments/docker-delivery.json'))
    args = parser.parse_args()
    if not 1 <= args.load <= 1000:
        parser.error('--load must be in 1..1000')
    health = api('/health')
    report = {'classifier': health['classifier'], 'host': subprocess.check_output(
                  ['docker', 'version', '--format', '{{.Server.Version}}'], text=True, timeout=10).strip(),
              'latency': database_latency(), 'load': delivery_run(args.load, False),
              'recovery': delivery_run(40, True),
              'limitations': ['One real database outage timing sample',
                              'Load uses normal synthetic logs via Docker and Fluentd, including container startup in batch timing',
                              'Duplicate rows after storage are measured, not retries on the wire',
                              'Scope ends at API observation, without dashboard refresh']}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'output': str(args.output), **report}))
    if any(report[name][key] for name in ('load', 'recovery') for key in ('missing', 'duplicate_rows')):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
