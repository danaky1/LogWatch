"""Collect labeled events from the local Docker stand through the analyzer API."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import uuid

from logwatch.classification import clean_text
from scripts.check_demo import request, request_with_ids
from scripts.check_sources import await_event, events, postgres


def nginx_context(row, app_id, http_status):
    payload = json.loads(json.loads(row['raw'])['log'])
    if (payload.get('event_id') != row['event_id'] or payload.get('app_event_id') != app_id
            or payload.get('status') != str(http_status) or payload.get('upstream_status') != str(http_status)):
        raise RuntimeError('Nginx log does not match the app event and observed HTTP response')
    return {key: payload[key] for key in ('method', 'route', 'status', 'upstream_status', 'app_event_id')}


def collect_postgres(run_id):
    """Identify the logs by unique probe markers and verify the server SQLSTATE."""
    table = 'logwatch_missing_' + secrets.token_hex(8)
    probe_user = 'logwatch_probe_' + secrets.token_hex(8)
    probes = [
        ('missing_relation', table, '42P01', 'ERROR', None,
         postgres('-c', f'SELECT * FROM {table}')),
        ('postgres_rejected_login', probe_user, '28P01', 'FATAL', 'authentication_failure',
         postgres('-h', 'db', '-U', probe_user, '-c', 'SELECT 1', env='PGPASSWORD=stand-probe')),
    ]
    rows = []
    for name, marker, sqlstate, level, label, result in probes:
        if result.returncode == 0 or marker not in result.stderr:
            raise RuntimeError(f'{name}: psql did not report the expected failure')
        event = await_event(service='postgresql', query=marker)
        raw = json.loads(event['raw'])
        if (event['level'] != level or not event['message'].endswith(f'(SQLSTATE {sqlstate})')
                or raw.get('source') != 'stderr' or not raw.get('container_id') or marker not in raw['log']):
            raise RuntimeError(f'{name}: received a different PostgreSQL log')
        action_id = f'{run_id}:{name}'
        rows.append(dict(id=action_id, run_id=run_id, timestamp=event['timestamp'], service='postgresql',
                         message=event['message'], group=f'postgresql:SQLSTATE {sqlstate}', action_id=action_id,
                         action=name, label=label, raw=raw, sqlstate=sqlstate, analyzer_id=event['id'],
                         label_basis='verified_psql_failure_and_server_sqlstate', provenance='docker-postgresql-v1'))
    return rows


def collect(include_outage, multi_source=False, require_style=None):
    run_id = str(uuid.uuid4())
    expected = {}

    def action(name, path, status, label='normal', **kwargs):
        actual, body, event_id, proxy_id = request_with_ids(path, via_proxy=multi_source, **kwargs)
        if actual != status:
            raise RuntimeError(f'{name}: expected HTTP {status}, received {actual}')
        if not event_id or event_id in expected or (multi_source and (not proxy_id or proxy_id in expected or proxy_id == event_id)):
            raise RuntimeError(f'{name}: missing or repeated event ID')
        metadata = dict(action=name, http_status=actual, label=label)
        expected[event_id] = ('demo-app', event_id, metadata)
        if multi_source:
            expected[proxy_id] = ('nginx', event_id, metadata)
        return body

    credentials = {'username': 'demo-user', 'password': os.getenv('DEMO_USER_PASSWORD', 'demo-user-password')}
    action('public_page', '/', 200)
    action('missing_page', '/missing-corpus-sample', 404)
    action('unauthenticated_profile', '/me', 401)
    action('invalid_login', '/login', 401, 'authentication_failure',
           data={**credentials, 'password': credentials['password'] + '-incorrect'})
    token = action('valid_login', '/login', 200, data=credentials)['token']
    try:
        action('valid_session', '/me', 200, token=token)
        action('user_denied_admin_access', '/admin', 403, 'access_denied', token=token)
    finally:
        action('logout', '/logout', 200, data={}, token=token)
    action('revoked_session', '/me', 401, token=token)
    if action('sql_query', '/db', 200)['result'] != 2:
        raise RuntimeError('SQL check returned an unexpected result')

    if include_outage:
        try:
            subprocess.run(['docker', 'compose', 'stop', 'db'], check=True)
            action('postgres_stopped', '/db', 503, 'dependency_unavailable')
        finally:
            subprocess.run(['docker', 'compose', 'start', 'db'], check=True)
        for _ in range(30):
            if request('/db')[0] == 200:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError('PostgreSQL did not recover')
        action('sql_after_recovery', '/db', 200)

    # The application and proxy can arrive in different Fluentd batches.
    pending = set(expected)
    received = {}
    deadline = time.monotonic() + 20
    while pending and time.monotonic() < deadline:
        for event_id in list(pending):
            service, app_id, metadata = expected[event_id]
            logs = events(service=service, event_id=event_id)
            if not logs:
                continue
            if len(logs) != 1 or logs[0]['event_id'] != event_id or logs[0]['service'] != service:
                raise RuntimeError('Analyzer returned an unrelated event')
            event = logs[0]
            row = dict(id=event_id, run_id=run_id, timestamp=event['timestamp'], service=service,
                       message=event['message'], group=clean_text(event['message']),
                       provenance='docker-demo-v1', **metadata)
            if multi_source:
                raw = json.loads(event['raw'])
                if not raw.get('container_id') or raw.get('source') != 'stdout':
                    raise RuntimeError(f'{service}: expected a Docker stdout log')
                row.update(action_id=app_id, raw=raw, analyzer_id=event['id'], label_basis='scenario_and_http_status')
                if require_style and service == 'demo-app':
                    payload = json.loads(raw['log'])
                    if payload.get('log_style') != require_style:
                        raise RuntimeError(f'Demo app did not use the required log style {require_style}')
                if service == 'nginx':
                    row.update(nginx_context(event, app_id, metadata['http_status']))
                    row.update(group=f"nginx:{event['message']}", label_basis='linked_app_action_and_http_status',
                               provenance='docker-nginx-v1')
            received[event_id] = row
            pending.remove(event_id)
        if pending:
            time.sleep(0.4)
    if pending:
        missing = ', '.join(f"{service}/{meta['action']}" for key, (service, _, meta) in expected.items() if key in pending)
        raise RuntimeError(f'Analyzer did not receive events for: {missing}')

    rows = [received[event_id] for event_id in expected]
    if multi_source:
        rows.extend(collect_postgres(run_id))
    counts = Counter(row['label'] for row in rows if row['label'] is not None)
    groups = {label: len({row['group'] for row in rows if row['label'] == label}) for label in counts}
    result = dict(run_id=run_id, event_count=len(rows), label_counts=counts, message_families_by_label=groups, rows=rows)
    if multi_source:
        result.update(source_counts=Counter(row['service'] for row in rows), unlabeled_count=len(rows) - sum(counts.values()))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--with-db-outage', action='store_true', help='Briefly stop the Compose db service and restore it')
    parser.add_argument('--multi-source', action='store_true', help='Collect paired Nginx and app logs plus PostgreSQL probes')
    parser.add_argument('--require-style', choices=['classic', 'development', 'control'])
    parser.add_argument('--output', type=Path, help='Output JSON path')
    args = parser.parse_args()
    if args.require_style and not args.multi_source:
        parser.error('--require-style needs --multi-source')
    corpus = collect(args.with_db_outage, args.multi_source, args.require_style)
    path = args.output or Path('data/corpus') / f"{corpus['run_id']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        json.dump(corpus, file, ensure_ascii=False, indent=2)
        file.write('\n')
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    summary = {'output': str(path), 'events': corpus['event_count'],
               'labels': corpus['label_counts'], 'families': corpus['message_families_by_label']}
    if args.multi_source:
        summary.update(sources=corpus['source_counts'], unlabeled=corpus['unlabeled_count'])
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
