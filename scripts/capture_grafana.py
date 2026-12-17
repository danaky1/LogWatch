"""Capture verified request logs from an isolated local Grafana instance."""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4


def get_json(port, path, *, headers=None, data=None):
    if path.startswith('/api/events'):
        from scripts.client import operator_headers
        headers = {**operator_headers(), **(headers or {})}
    payload = json.dumps(data).encode() if data is not None else None
    request = Request(f'http://127.0.0.1:{port}' + path, data=payload, headers=headers or {})
    try:
        response = urlopen(request, timeout=12)
    except HTTPError as error:
        response = error
    with response:
        return response.code, json.load(response)


def basic(user, password):
    value = base64.b64encode(f'{user}:{password}'.encode()).decode('ascii')
    return {'Authorization': f'Basic {value}'}


def wait_for(probe, description, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(0.25)
    raise RuntimeError(f'Timed out waiting for {description}')


def capture(args):
    compose = ['docker', 'compose', '-p', args.project, '-f', 'compose.yaml', '-f', 'experiments/grafana.compose.yaml']
    for service, internal_port, expected_port in (('grafana', '3000', args.grafana_port),
                                                ('analyzer', '8080', args.analyzer_port)):
        published = subprocess.check_output([*compose, 'port', service, internal_port], text=True, timeout=10).strip()
        if published != f'127.0.0.1:{expected_port}':
            raise RuntimeError(f'Port for {service} does not match the named local experiment')
    run = uuid4().hex[:12]
    admin = basic('logwatch-admin', 'logwatch-local-admin')
    user = f'review-{run}'
    viewer_password = uuid4().hex
    viewer = basic(user, viewer_password)
    rows = []

    def database_healthy():
        try:
            status, body = get_json(args.grafana_port, '/api/health')
        except OSError:
            return None
        return body if status == 200 and body.get('database') == 'ok' else None

    health = wait_for(database_healthy, 'Grafana and its database')
    container = subprocess.check_output([*compose, 'ps', '-q', 'grafana'], text=True, timeout=10).strip()
    if not container:
        raise RuntimeError('Grafana container was not found in the named experiment')
    container_id = subprocess.check_output(['docker', 'inspect', '--format', '{{.Id}}', container], text=True, timeout=10).strip()
    image_id = subprocess.check_output(['docker', 'inspect', '--format', '{{.Image}}', container], text=True, timeout=10).strip()

    def action(name, path, expected_status, label, *, auth=None, data=None):
        marker = f'http://127.0.0.1:{args.grafana_port}/logwatch-probe/{run}/{name}'
        headers = {'Referer': marker, 'Content-Type': 'application/json', **(auth or {})}
        status, body = get_json(args.grafana_port, path, headers=headers, data=data)
        if status != expected_status:
            raise RuntimeError(f'{name}: expected HTTP {expected_status}, received {status}')

        def find_request_log():
            _, events = get_json(args.analyzer_port, '/api/events?' + urlencode({'service': 'grafana'}))
            candidates = []
            for event in events:
                raw = json.loads(event['raw'])
                if raw.get('container_id') != container_id:
                    continue
                try:
                    original = json.loads(raw['log'])
                except json.JSONDecodeError:
                    continue
                if original.get('referer') == marker and original.get('status') == status:
                    candidates.append((event, raw, original))
            if len(candidates) > 1:
                raise RuntimeError(f'{name}: multiple request logs with the same correlation marker')
            return candidates[0] if candidates else None

        event, raw, original = wait_for(find_request_log, f'{name} request log')
        if original.get('path') != path or original.get('method') != ('POST' if data is not None else 'GET'):
            raise RuntimeError(f'{name}: captured a different request')
        rows.append({'id': f'{run}:{name}', 'run_id': run, 'action': name, 'timestamp': event['timestamp'],
                     'service': 'grafana', 'analyzer_id': event['id'], 'message': event['message'], 'label': label,
                     'http_status': status, 'path': path, 'raw': raw,
                     'label_basis': 'predefined_action_http_response_and_correlated_grafana_router_log'})
        return body

    action('organization_read', '/api/org', 200, 'normal', auth=admin)
    action('viewer_created', '/api/admin/users', 200, 'normal', auth=admin,
           data={'name': user, 'email': f'{user}@example.invalid', 'login': user, 'password': viewer_password})
    profile = action('viewer_profile', '/api/user', 200, 'normal', auth=viewer)
    if profile.get('login') != user or profile.get('isGrafanaAdmin'):
        raise RuntimeError('Expected a non-admin account')
    action('expected_no_session', '/api/user', 401, 'normal')
    action('viewer_search', '/api/search', 200, 'normal', auth=viewer)
    action('viewer_denied_admin', '/api/admin/stats', 403, 'access_denied', auth=viewer)
    action('administrator_allowed', '/api/admin/stats', 200, 'normal', auth=admin)
    # One rejected sign-in is a fixture event, not a generated incident.
    action('wrong_password_once', '/login', 401, 'authentication_failure',
           data={'user': user, 'password': uuid4().hex})
    try:
        subprocess.run([*compose, 'stop', 'grafana-db'], check=True, timeout=45)
        health_status, failure = get_json(args.grafana_port, '/api/health')
        if health_status != 503 or failure.get('database') != 'failing':
            raise RuntimeError('Grafana did not verify the database outage')
        # The health endpoint is excluded from request logging. A normal API
        # read with valid credentials records the actual backend error instead.
        action('database_unavailable', '/api/org', 401, 'dependency_unavailable', auth=admin)
        native = json.loads(rows[-1]['raw']['log'])
        if not native.get('error') or native['error'] == 'cannot authenticate request':
            raise RuntimeError('The native request log did not describe the backend failure')
        rows[-1].update(verification={'grafana_database_health_http_status': health_status,
                                      'grafana_database_health': failure['database']},
                        label_basis='isolated_database_stop_verified_by_health_api_and_native_backend_error')
    finally:
        subprocess.run([*compose, 'start', 'grafana-db'], check=True, timeout=45)
    wait_for(database_healthy, 'Grafana database recovery', timeout=45)
    action('database_recovered', '/api/org', 200, 'normal', auth=admin)
    return {'run_id': run, 'source': 'Grafana request logs', 'grafana_version': health['version'],
            'image_id': image_id, 'scenario_count': len(rows), 'rows': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', required=True, help='Name of the isolated Compose project')
    parser.add_argument('--grafana-port', type=int, default=int(os.getenv('GRAFANA_LAB_PORT', '13000')))
    parser.add_argument('--analyzer-port', type=int, default=int(os.getenv('LOGWATCH_PORT', '18080')))
    parser.add_argument('--output', type=Path, default=Path('data/corpus/grafana-transfer.json'))
    args = parser.parse_args()
    report = capture(args)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'output': str(args.output), 'version': report['grafana_version'], 'scenarios': report['scenario_count']}))


if __name__ == '__main__':
    main()
