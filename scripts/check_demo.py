"""Exercise real Docker authentication and PostgreSQL, including a brief DB outage."""
import json
import subprocess
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError


def request_with_ids(path, data=None, token=None, *, via_proxy=False):
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    port = 8001 if via_proxy else 8000
    req = Request(f'http://127.0.0.1:{port}' + path, json.dumps(data).encode() if data is not None else None, headers)
    try:
        response = urlopen(req, timeout=8)
    except HTTPError as error:
        response = error
    with response:
        return (response.code, json.load(response), response.headers.get('X-LogWatch-Event-ID'),
                response.headers.get('X-LogWatch-Proxy-ID'))


def request(path, data=None, token=None, *, with_event_id=False):
    result = request_with_ids(path, data, token)
    return result[:3] if with_event_id else result[:2]


def main():
    status, login = request('/login', {'username': 'demo-user', 'password': 'demo-user-password'})
    assert status == 200
    token = login['token']
    assert request('/me', token=token)[0] == 200
    assert request('/admin', token=token)[0] == 403
    status, admin = request('/login', {'username': 'demo-admin', 'password': 'demo-admin-password'})
    assert status == 200 and request('/admin', token=admin['token'])[0] == 200
    request('/logout', {}, token)
    assert request('/me', token=token)[0] == 401
    request('/logout', {}, admin['token'])
    status, query = request('/db')
    assert status == 200 and query['result'] == 2 and query['database'] == 'demo'
    try:
        subprocess.run(['docker', 'compose', 'stop', 'db'], check=True)
        assert request('/db')[0] == 503
    finally:
        subprocess.run(['docker', 'compose', 'start', 'db'], check=True)
    for _ in range(30):
        if request('/db')[0] == 200:
            print(json.dumps({'authentication': 'PASS', 'roles': 'PASS', 'logout': 'PASS',
                              'sql_result': 2, 'database_outage_and_recovery': 'PASS'}))
            return
        time.sleep(0.5)
    raise RuntimeError('Database did not recover')


if __name__ == '__main__':
    main()
