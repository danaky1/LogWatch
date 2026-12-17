"""Measure event-to-card latency through Docker, Fluentd, API and a real browser."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import random
import statistics
import subprocess
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4

from playwright.sync_api import sync_playwright
from scripts.check_compose import basic


API_POLL = 0.1
EMITTER = '''
from datetime import datetime, timezone
import json, sys, time

prefix, offsets, rate = sys.argv[1], json.loads(sys.argv[2]), int(sys.argv[3])
begin = time.monotonic()
finish = offsets[-1] + 6
sample = background = 0

def write(service, suffix, message):
    timestamp = datetime.now(timezone.utc).isoformat()
    print(json.dumps(dict(service=service, event_id=prefix+'-'+suffix, message=message, timestamp=timestamp)), flush=True)

while True:
    sample_at = offsets[sample] if sample < len(offsets) else float('inf')
    background_at = background / rate if rate else float('inf')
    at = min(sample_at, background_at)
    if at > finish:
        break
    time.sleep(max(0, begin + at - time.monotonic()))
    if sample_at <= background_at:
        key = f'case-{sample:03}'
        write(prefix+'-'+key, key, 'Database connection failed')
        sample += 1
    else:
        write(prefix+'-background', f'log-{background:04}', 'Normal benchmark event')
        background += 1
write(prefix+'-background', 'finished', 'Benchmark complete')
time.sleep(0.5)
'''

DOM_OBSERVER = '''names => {
  const targets = new Set(names);
  const seen = {};
  const received = {};
  let latestResponse = 0;
  const originalFetch = window.fetch.bind(window);
  window.fetch = async (url, options) => {
    const response = await originalFetch(url, options);
    if (response.ok && url.startsWith('/api/incidents?')) latestResponse = Date.now();
    return response;
  };
  const table = document.getElementById('incidents');
  function scan() {
    for (const row of table.rows) {
      const service = row.cells[1]?.textContent;
      if (targets.has(service) && !(service in seen) && row.getBoundingClientRect().height > 0) {
        seen[service] = Date.now();
        received[service] = latestResponse;
      }
    }
  }
  scan();
  new MutationObserver(scan).observe(table, {childList: true});
  window.logwatchBenchmarkSeen = seen;
  window.logwatchBenchmarkResponses = received;
}'''


def now_ms():
    return time.time_ns() / 1_000_000


def fetch(base, path):
    from scripts.client import operator_headers
    headers = operator_headers()
    with urlopen(Request(base + path, headers=headers), timeout=5) as response:
        return json.load(response)


def collect_api(base, targets):
    seen = {}
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        incidents = fetch(base, '/api/incidents')
        observed_at = now_ms()
        for row in incidents:
            if row['service'] in targets and row['type'] == 'database_unavailable':
                seen.setdefault(row['service'], (observed_at, row['id']))
        if seen.keys() == targets:
            return seen
        time.sleep(API_POLL)
    raise RuntimeError(f'API did not show every sample: {sorted(targets - seen.keys())}')


def statistics_ms(values):
    ordered = sorted(values)
    return {'min_ms': round(ordered[0], 1), 'median_ms': round(statistics.median(ordered), 1),
            'p95_ms': round(ordered[math.ceil(0.95 * len(ordered)) - 1], 1), 'max_ms': round(ordered[-1], 1)}


def stored_background_count(compose, env, service):
    check = """
import os, psycopg, sys
with psycopg.connect(os.environ['LOGWATCH_POSTGRES_DSN']) as db:
    print(db.execute('SELECT COUNT(*) FROM events WHERE service=%s AND message=%s',
                     (sys.argv[1], 'Normal benchmark event')).fetchone()[0])
"""
    result = subprocess.check_output([*compose, 'exec', '-T', 'analyzer', 'python', '-c', check, service],
                                     env=env, text=True, timeout=10)
    return int(result.strip())


def measure(browser, base, compose, env, count, rate):
    from datetime import datetime

    prefix = 'latency-' + uuid4().hex[:12]
    targets = {f'{prefix}-case-{i:03}' for i in range(count)}
    generator = random.Random(2404)
    offsets = [0.8]
    for _ in range(count - 1):
        offsets.append(round(offsets[-1] + generator.uniform(0.7, 1.6), 3))
    from scripts.client import settings
    values = settings()
    password = values.get('LOGWATCH_OPERATOR_PASSWORD')
    credentials = {'username': values.get('LOGWATCH_OPERATOR_USER', 'operator'), 'password': password} if password else None
    page = browser.new_page(http_credentials=credentials)
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    try:
        page.goto(base + '/')
        page.wait_for_function("document.querySelector('#classifier-name').textContent === 'rules-v1'")
        page.evaluate(DOM_OBSERVER, sorted(targets))
        samples = {}
        background = []
        with ThreadPoolExecutor(max_workers=1) as workers:
            pending_api = workers.submit(collect_api, base, targets)
            command = [*compose, 'run', '--rm', '--no-deps', '-T', 'demo-app',
                       'python', '-u', '-c', EMITTER, prefix, json.dumps(offsets), str(rate)]
            # Chromium's own page timers keep running during this subprocess call.
            result = subprocess.run(command, env=env, capture_output=True, text=True, check=True, timeout=65)
            for line in result.stdout.splitlines():
                record = json.loads(line)
                emitted = datetime.fromisoformat(record['timestamp']).timestamp() * 1000
                if record['service'] in targets:
                    samples[record['service']] = (emitted, record['event_id'])
                elif record['message'] == 'Normal benchmark event':
                    background.append(emitted)
            if samples.keys() != targets:
                raise RuntimeError('The producer did not emit every sample')
            api_seen = pending_api.result(timeout=25)
        page.wait_for_function('count => Object.keys(window.logwatchBenchmarkSeen).length === count', arg=count, timeout=20000)
        dom_seen = page.evaluate('window.logwatchBenchmarkSeen')
        browser_received = page.evaluate('window.logwatchBenchmarkResponses')
        if errors:
            raise RuntimeError(f'Browser reported a JavaScript error: {errors[0]}')

        observations = []
        for service in sorted(targets):
            timestamp, event_id = samples[service]
            observed_at, incident_id = api_seen[service]
            detail = fetch(base, f'/api/incidents/{incident_id}')
            event = next((row for row in detail['events'] if row['event_id'] == event_id), None)
            if event is None:
                raise RuntimeError('A timing sample was linked to a different event')
            ingested = datetime.fromisoformat(event['received_at']).timestamp() * 1000
            api_ms = observed_at - timestamp
            browser_ms = dom_seen[service] - timestamp
            response_at = browser_received[service]
            if not timestamp <= ingested <= min(observed_at, response_at) or response_at > dom_seen[service]:
                raise RuntimeError('Producer and observer clocks disagree')
            if rate and (not background or not min(background) <= timestamp <= max(background)):
                raise RuntimeError('A loaded sample was emitted outside the background stream')
            observations.append({'service': service, 'event_id': event_id, 'incident_id': incident_id,
                                 'event_to_api_ms': round(api_ms, 1), 'event_to_browser_ms': round(browser_ms, 1),
                                 'event_to_ingestion_ms': round(ingested - timestamp, 1),
                                 'ingestion_to_api_ms': round(observed_at - ingested, 1),
                                 'ingestion_to_browser_response_ms': round(response_at - ingested, 1),
                                 'browser_response_to_dom_ms': dom_seen[service] - response_at})
        barrier_query = urlencode({'service': prefix + '-background', 'event_id': prefix + '-finished'})
        deadline = time.monotonic() + 8
        while not fetch(base, '/api/events?' + barrier_query):
            if time.monotonic() >= deadline:
                raise RuntimeError('Fluentd did not deliver the end marker')
            time.sleep(API_POLL)
        stored_background = stored_background_count(compose, env, prefix + '-background')
        if stored_background != len(background):
            raise RuntimeError(f'Expected {len(background)} background events in storage, found {stored_background}')
        return {'sample_count': count, 'target_background_events_per_second': rate,
                'background_events_emitted': len(background), 'background_events_stored': stored_background,
                'observed_background_emit_rate': round((len(background) - 1) * 1000 / (max(background) - min(background)), 2)
                if len(background) > 1 else 0,
                'api': statistics_ms([r['event_to_api_ms'] for r in observations]),
                'browser': statistics_ms([r['event_to_browser_ms'] for r in observations]), 'samples': observations}
    finally:
        page.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', required=True)
    parser.add_argument('--analyzer-port', type=int, default=18080)
    parser.add_argument('--collector-port', type=int, default=34224)
    parser.add_argument('--samples', type=int, default=12)
    parser.add_argument('--rounds', type=int, default=1, help='Repeat with reverse order on every other round')
    parser.add_argument('--background-rate', type=int, default=60)
    parser.add_argument('--output', type=Path, default=Path('data/experiments/latency-series.json'))
    args = parser.parse_args()
    if not 2 <= args.samples <= 24 or not 1 <= args.background_rate <= 100 or not 1 <= args.rounds <= 5:
        parser.error('Use 2–24 samples and 1–100 background events per second')
    env = {**os.environ, 'LOGWATCH_PORT': str(args.analyzer_port), 'FLUENTD_PORT': str(args.collector_port)}
    compose = ['docker', 'compose', '-p', args.project, '-f', 'compose.yaml', '-f', 'experiments/grafana.compose.yaml']
    published = subprocess.check_output([*compose, 'port', 'analyzer', '8080'], env=env, text=True, timeout=10).strip()
    if published != f'127.0.0.1:{args.analyzer_port}':
        raise RuntimeError('Analyzer port does not match the named Compose project')
    base = f'http://{published}'
    if fetch(base, '/health')['classifier'] != 'rules-v1':
        raise RuntimeError('Latency series requires the standard rule classifier')
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        order = [('idle', 0), ('background_load', args.background_rate)]
        rounds = {name: [] for name, _ in order}
        for index in range(args.rounds):
            for name, rate in (order if index % 2 == 0 else reversed(order)):
                rounds[name].append(measure(browser, base, compose, env, args.samples, rate))
        browser_version = browser.version
        browser.close()
    conditions = {}
    for name, passes in rounds.items():
        samples = [sample for run in passes for sample in run['samples']]
        conditions[name] = {key: sum(run[key] for run in passes) for key in
                            ('sample_count', 'background_events_emitted', 'background_events_stored')}
        conditions[name].update(target_background_events_per_second=passes[0]['target_background_events_per_second'],
                                observed_background_emit_rate=round(statistics.mean(run['observed_background_emit_rate'] for run in passes), 2),
                                rounds=len(passes), samples=samples)
        for key in samples[0].keys() - {'service', 'event_id', 'incident_id'}:
            report_key = {'event_to_api_ms': 'api', 'event_to_browser_ms': 'browser'}.get(key, key)
            conditions[name][report_key] = statistics_ms([row[key] for row in samples])
    report = {'conditions': conditions, 'classifier': 'rules-v1', 'chromium_version': browser_version,
              'api_poll_interval_ms': int(API_POLL * 1000), 'dashboard_refresh_interval_ms': 5000,
              'notes': ['Measured from a container-emitted incident-eligible event, using a distinct service for each sample',
                        'The event is a delivery fixture, without a PostgreSQL restart or query in the timed path',
                        'Ingestion time precedes queue admission; the API phase includes queueing, processing, commit and polling',
                        'The browser observes the first DOM row rendered by normal dashboard polling',
                        'One local host with shared wall-clock timestamps. Nearest-rank p95 is descriptive for the sample']}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'output': str(args.output), 'conditions': {name: {k: v for k, v in result.items() if k != 'samples'}
                                                               for name, result in conditions.items()}}))


if __name__ == '__main__':
    main()
