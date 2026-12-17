"""Generate actual HTTP traffic; no labels are sent to the detector."""
import argparse
import json
from urllib.error import HTTPError
from urllib.request import urlopen, Request


def run(base, scenario):
    route, count, expected = {
        "normal": ("/", 10, 200),
        "brute-force": ("/login", 7, 401),
        "access-denied": ("/admin", 7, 403),
        "database": ("/db", 3, 503),
    }[scenario]
    for _ in range(count):
        try:
            request = Request(base + route, json.dumps({'username': 'demo-user', 'password': 'wrong-password'}).encode(), {'Content-Type': 'application/json'}) if scenario == 'brute-force' else base + route
            response = urlopen(request, timeout=5)
        except HTTPError as exc:
            response = exc
        with response:
            status = response.code
            response.read()
        if status != expected:
            raise RuntimeError(f"Expected HTTP {expected}, received {status}. For database scenario, stop the db container first.")
    print(json.dumps({"scenario": scenario, "requests": count, "expected_http_status": expected}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=["normal", "brute-force", "access-denied", "database"])
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    run(args.url.rstrip("/"), args.scenario)
