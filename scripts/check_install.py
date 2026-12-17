"""Verify a configured instance and send one harmless source probe."""
import argparse
import base64
import json
import os
import ssl
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from uuid import uuid4


def read_env(path):
    values = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip().strip("\"'")
    return {**values, **os.environ}


def check(base, settings, context=None):
    def request(path, auth, payload=None):
        req = Request(base.rstrip("/") + path, headers={"Authorization": auth, "Content-Type": "application/json"},
                      data=json.dumps(payload).encode() if payload is not None else None)
        with urlopen(req, timeout=15, context=context) as response:
            return json.load(response)
    user = settings.get("LOGWATCH_OPERATOR_USER", "operator")
    password = settings.get("LOGWATCH_OPERATOR_PASSWORD", "")
    token = settings.get("LOGWATCH_COLLECTOR_TOKEN", "")
    if not password or not token:
        raise ValueError("Set operator credentials and collector token in .env or environment")
    auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
    if request("/ready", auth)["status"] != "ready":
        raise ValueError("Storage is not ready")
    if request("/api/session", auth)["role"] != "operator":
        raise ValueError("Operator login failed")
    identifier = "install-" + uuid4().hex
    result = request("/api/events", "Bearer " + token,
                     {"event_id": identifier, "service": "installation-check", "message": "LogWatch installation probe"})
    rows = request("/api/events?" + urlencode({"event_id": identifier}), auth)
    if result["accepted"] != 1 or len(rows) != 1:
        raise ValueError("Source probe was not persisted")
    return {"ready": True, "operator": True, "ingestion": True, "event_id": identifier}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--ca-file", type=Path, help="Trust this test/private CA without disabling certificate validation")
    args = parser.parse_args()
    settings = read_env(args.env_file)
    base = args.url or "http://127.0.0.1:" + settings.get("LOGWATCH_PORT", "8080")
    context = ssl.create_default_context(cafile=str(args.ca_file)) if args.ca_file else None
    print(json.dumps(check(base, settings, context)))


if __name__ == "__main__":
    main()
