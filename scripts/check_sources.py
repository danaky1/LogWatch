"""Verify Nginx and PostgreSQL log delivery on the local Docker stand."""
import argparse
import json
import secrets
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from scripts.client import analyzer_request


def proxy_request(path, expected_status, data=None):
    payload = json.dumps(data).encode() if data is not None else None
    request = Request('http://127.0.0.1:8001' + path, payload, {'Content-Type': 'application/json'})
    try:
        response = urlopen(request, timeout=12)
    except HTTPError as error:
        response = error
    with response:
        response.read()
        if response.code != expected_status:
            raise RuntimeError(f'Expected HTTP {expected_status}, got {response.code}')
        return response.headers['X-LogWatch-Proxy-ID'], response.headers['X-LogWatch-Event-ID']


def events(**filters):
    query = urlencode(filters)
    with urlopen(analyzer_request('/api/events?' + query), timeout=3) as response:
        return json.load(response)


def await_event(**filters):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        rows = events(**filters)
        if rows:
            return rows[0]
        time.sleep(0.3)
    raise RuntimeError(f'Fluentd did not deliver event for {filters}')


def postgres(*args, env=None):
    command = ['docker', 'compose', 'exec', '-T']
    if env:
        command.extend(['-e', env])
    return subprocess.run([*command, 'db', 'psql', '-X', '-w', '-U', 'demo', '-d', 'demo', *args],
                          capture_output=True, text=True, timeout=10)


def main(include_outage=False):
    privacy_marker = 'query-marker-' + secrets.token_hex(8)
    cases = [
        ('/', 200, None, '/'),
        ('/me', 401, None, '/me'),
        ('/login', 401, {'username': 'demo-user', 'password': privacy_marker}, '/login'),
        ('/admin', 403, None, '/admin'),
        ('/db', 200, None, '/db'),
        ('/unlisted?' + privacy_marker, 404, None, '/other'),
    ]
    verified = []
    for path, status, data, route in cases:
        proxy_id, app_id = proxy_request(path, status, data)
        if not proxy_id or not app_id:
            raise RuntimeError('Expected both proxy and app event IDs')
        nginx = await_event(service='nginx', event_id=proxy_id)
        app = await_event(service='demo-app', event_id=app_id)
        envelope = json.loads(nginx['raw'])
        payload = json.loads(envelope['log'])
        assert envelope['container_id'] and envelope['source'] == 'stdout'
        assert payload['app_event_id'] == app_id and payload['route'] == route
        assert payload['status'] == payload['upstream_status'] == str(status)
        assert privacy_marker not in nginx['raw'] and privacy_marker not in app['raw']
        verified.append(dict(route=route, status=status, proxy=nginx['message'], app=app['message']))
    assert verified[1]['proxy'] == verified[2]['proxy'] and verified[1]['app'] != verified[2]['app']

    table = 'logwatch_missing_' + secrets.token_hex(8)
    result = postgres('-c', f'SELECT * FROM {table}')
    assert result.returncode != 0 and table in result.stderr, result.stderr
    pg = await_event(service='postgresql', query=table)
    envelope = json.loads(pg['raw'])
    assert envelope['container_id'] and envelope['source'] == 'stderr'
    assert pg['level'] == 'ERROR' and 'SQLSTATE 42P01' in pg['message']
    assert 'SELECT' not in envelope['log']

    # A single rejected connection verifies database authentication telemetry.
    probe_user = 'logwatch_probe_' + secrets.token_hex(8)
    result = postgres('-h', 'db', '-U', probe_user, '-c', 'SELECT 1', env='PGPASSWORD=stand-probe')
    assert result.returncode != 0 and 'password authentication failed' in result.stderr, result.stderr
    failure = await_event(service='postgresql', query=probe_user)
    assert failure['level'] == 'FATAL' and 'SQLSTATE 28P01' in failure['message']
    result = {'http_pairs': verified, 'postgresql': ['ERROR 42P01', 'FATAL 28P01']}
    if include_outage:
        try:
            subprocess.run(['docker', 'compose', 'stop', 'db'], check=True)
            proxy_id, app_id = proxy_request('/db', 503)
        finally:
            subprocess.run(['docker', 'compose', 'up', '-d', '--no-deps', '--wait', '--wait-timeout', '30', 'db'], check=True)
        proxy_request('/db', 200)
        nginx = await_event(service='nginx', event_id=proxy_id)
        app = await_event(service='demo-app', event_id=app_id)
        payload = json.loads(json.loads(nginx['raw'])['log'])
        assert payload['app_event_id'] == app_id and payload['upstream_status'] == '503'
        assert app['message'] == 'Database connection failed'
        result['db_outage'] = {'proxy': nginx['message'], 'app': app['message'], 'recovered': True}
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--with-db-outage', action='store_true', help='Briefly stop and restore the local Compose database')
    main(parser.parse_args().with_db_outage)
