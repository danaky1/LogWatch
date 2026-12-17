"""Replay incident scenarios offline using messages captured from the local stand."""
import argparse
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from statistics import median

from logwatch.classification import load_classifier
from logwatch.sandbox import SandboxStore as Store
from logwatch.core import RULES


CLIENT = '192.0.2.1'
OTHER_CLIENT = '192.0.2.2'


@dataclass(frozen=True)
class Step:
    seconds: float
    action: str
    source_ip: str = CLIENT


@dataclass(frozen=True)
class ExpectedIncident:
    type: str
    service: str
    source_ip: str
    onset_seconds: float
    eligible_seconds: float


@dataclass(frozen=True)
class Scenario:
    name: str
    steps: tuple[Step, ...]
    expected: tuple[ExpectedIncident, ...] = ()


# The expected outcomes are specified independently of Store and its configured rules.
SCENARIOS = (
    Scenario('ordinary_traffic', (Step(0, 'public_page'), Step(10, 'valid_login'),
                                  Step(15, 'valid_session'), Step(25, 'sql_query'), Step(30, 'logout'))),
    Scenario('expected_missing_session', tuple(Step(t, 'unauthenticated_profile') for t in (0, 8, 16, 24, 32, 40))),
    Scenario('single_invalid_login', (Step(0, 'invalid_login'), Step(10, 'valid_login'))),
    Scenario('single_denied_access', (Step(0, 'user_denied_admin_access'),)),
    Scenario('login_burst', tuple(Step(t, 'invalid_login') for t in (0, 10, 20, 30, 40, 50)),
             (ExpectedIncident('brute_force', 'demo-app', CLIENT, 0, 40),)),
    Scenario('login_at_window_boundary', tuple(Step(t, 'invalid_login') for t in (0, 15, 30, 45, 60)),
             (ExpectedIncident('brute_force', 'demo-app', CLIENT, 0, 60),)),
    Scenario('login_outside_window', tuple(Step(t, 'invalid_login') for t in (0, 15, 30, 45, 60.001))),
    Scenario('login_from_separate_clients', tuple(Step(t, 'invalid_login', CLIENT if t % 2 == 0 else OTHER_CLIENT)
                                                   for t in range(6))),
    Scenario('repeated_denied_access', tuple(Step(t, 'user_denied_admin_access') for t in (0, 10, 20, 30, 40)),
             (ExpectedIncident('forbidden_access', 'demo-app', CLIENT, 0, 40),)),
    Scenario('database_outage_and_recovery', (Step(0, 'sql_query'), Step(10, 'postgres_stopped'),
                                              Step(20, 'postgres_stopped'), Step(30, 'sql_after_recovery')),
             (ExpectedIncident('database_unavailable', 'demo-app', 'dependency', 10, 10),)),
    Scenario('isolated_postgresql_errors', (Step(0, 'missing_relation', 'unknown'),
                                           Step(10, 'postgres_rejected_login', 'unknown'))),
)


def select_templates(corpus):
    required = {step.action for scenario in SCENARIOS for step in scenario.steps}
    templates = defaultdict(dict)
    for row in corpus['rows']:
        action, service = row['action'], row['service']
        if action in required:
            if service in templates[action]:
                raise ValueError(f'Multiple templates for {action}/{service}')
            templates[action][service] = row

    for action in sorted(required):
        sources = templates[action]
        if action in ('missing_relation', 'postgres_rejected_login'):
            if sources.keys() != {'postgresql'}:
                raise ValueError(f'{action}: expected one PostgreSQL template')
            continue
        if sources.keys() != {'demo-app', 'nginx'}:
            raise ValueError(f'{action}: expected both application and Nginx templates')
        app, proxy = sources['demo-app'], sources['nginx']
        if (proxy['app_event_id'] != app['id'] or proxy['action_id'] != app['action_id']
                or proxy['http_status'] != app['http_status'] or proxy['label'] != app['label']):
            raise ValueError(f'{action}: inconsistent proxy/app pair')
    return templates


def incident_key(incident):
    return incident['type'], incident['service'], incident['source_ip']


def replay_record(row, *, event_id, service, source_ip, timestamp):
    record = {'event_id': event_id, 'service': service, 'source_ip': source_ip,
              'message': row['message'], 'timestamp': timestamp}
    if service == 'demo-app' and 'raw' in row:
        payload = json.loads(row['raw']['log'])
        record.update({key: payload[key] for key in ('method', 'route', 'http_status') if key in payload})
    if service == 'postgresql' and 'sqlstate' in row:
        record['sqlstate'] = row['sqlstate']
    return record


def replay(scenario, templates, classifier):
    observed = {}
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
    store = Store(classifier=classifier)
    try:
        for index, step in enumerate(scenario.steps):
            timestamp = (base + timedelta(seconds=step.seconds)).isoformat()
            records = [replay_record(row, event_id=f'{index}:{service}', service=service,
                                     source_ip=step.source_ip, timestamp=timestamp)
                       for service, row in sorted(templates[step.action].items())]
            store.ingest(records)
            for incident in store.incidents():
                first_seen = observed.get(incident['id'], {}).get('first_seen_seconds', step.seconds)
                observation = {key: incident[key] for key in ('type', 'service', 'source_ip', 'evidence_count')}
                observed[incident['id']] = {**observation, 'first_seen_seconds': first_seen}
    finally:
        store.close()

    unmatched = list(observed.values())
    matches, missed = [], []
    for expected in map(asdict, scenario.expected):
        candidates = (item for item in unmatched if incident_key(item) == incident_key(expected)
                      and item['first_seen_seconds'] >= expected['eligible_seconds'])
        match = min(candidates, key=lambda item: item['first_seen_seconds'], default=None)
        if match is None:
            missed.append(expected)
            continue
        unmatched.remove(match)
        matches.append({'expected': expected, 'observed': match,
                        'delay_from_onset_seconds': round(match['first_seen_seconds'] - expected['onset_seconds'], 3),
                        'delay_after_eligibility_seconds': round(match['first_seen_seconds'] - expected['eligible_seconds'], 3)})
    return {'name': scenario.name, 'matches': matches, 'missed': missed, 'unexpected': unmatched}


def evaluate(templates, classifier, scenarios=SCENARIOS):
    results = [replay(scenario, templates, classifier) for scenario in scenarios]
    delays = [match['delay_from_onset_seconds'] for result in results for match in result['matches']]
    return {'classifier': classifier.name, 'scenarios': results,
            'matched': len(delays), 'missed': sum(len(r['missed']) for r in results),
            'unexpected': sum(len(r['unexpected']) for r in results),
            'median_delay_from_onset_seconds': median(delays) if delays else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path, default=Path('data/corpus/multiservice-first.json'))
    parser.add_argument('--model', type=Path, help='Optional frozen model to compare with rules')
    parser.add_argument('--output', type=Path, default=Path('data/experiments/incident-replay.json'))
    args = parser.parse_args()

    raw_corpus = args.corpus.read_bytes()
    templates = select_templates(json.loads(raw_corpus))
    manifest = [asdict(scenario) for scenario in SCENARIOS]
    classifiers = {'rules': load_classifier('rules')}
    if args.model:
        classifiers['hybrid'] = load_classifier('hybrid', args.model)
    results = {name: evaluate(templates, classifier) for name, classifier in classifiers.items()}
    report = {'protocol': 'development-replay-v1',
              'limitations': ['Previously inspected Docker messages with synthetic timestamps, repetitions and client addresses',
                              'Delays use simulated event time, without Fluentd, HTTP or UI delivery',
                              'The replay passes message text to the classifier. Proxy/app context is not used as a feature'],
              'corpus_sha256': hashlib.sha256(raw_corpus).hexdigest(),
              'manifest_sha256': hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest(),
              'model_sha256': hashlib.sha256(args.model.read_bytes()).hexdigest() if args.model else None,
              'correlation_policies': {category: {'type': kind, 'threshold': threshold, 'window_seconds': window,
                                                 'severity': severity}
                                       for category, (kind, threshold, window, severity) in RULES.items()},
              'manifest': manifest, 'results': results}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    summaries = {name: {key: result[key] for key in ('matched', 'missed', 'unexpected')} for name, result in results.items()}
    print(json.dumps({'output': str(args.output), 'scenarios': len(manifest), **summaries}))


if __name__ == '__main__':
    main()
