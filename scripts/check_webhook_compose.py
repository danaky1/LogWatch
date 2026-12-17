"""Exercise the notification process against a disposable receiver inside an isolated Compose network."""
import argparse
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from scripts.check_compose import basic, compose_port, exchange, wait_for
from scripts.check_install import read_env


RECEIVER = """import json
from http.server import BaseHTTPRequestHandler,HTTPServer
received=[]
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        body=json.dumps(received).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        row=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert self.headers.get('Authorization')=='Bearer local-test-receiver'
        received.append(row)
        self.send_response(503 if len(received)==1 else 204)
        self.end_headers()
HTTPServer(('0.0.0.0',9000),Handler).serve_forever()
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not args.project.startswith("logwatch-qa-") and not args.project.startswith("logwatch-ci-"):
        parser.error("Use a disposable logwatch-qa-* or logwatch-ci-* project")
    env = read_env(args.env_file)
    env.update(LOGWATCH_NOTIFICATIONS_ENABLED="1", LOGWATCH_WEBHOOK_URL="http://receiver:9000/",
               LOGWATCH_WEBHOOK_TOKEN="local-test-receiver")
    directory = Path("instance") / args.project
    directory.mkdir(parents=True, exist_ok=True)
    overlay = directory / "webhook.compose.json"
    overlay.write_text(json.dumps({"services": {"receiver": {
        "build": {"context": ".", "target": "analyzer"},
        "command": ["python", "-u", "-c", RECEIVER],
        "healthcheck": {"test": ["CMD", "python", "-c", "import urllib.request;urllib.request.urlopen('http://localhost:9000')"],
                        "interval": "1s", "timeout": "2s", "retries": 20}}}}), encoding="utf-8")
    command = ["docker", "compose", "--env-file", str(args.env_file), "-p", args.project, "-f", "compose.yaml"]
    command.extend(["-f", str(overlay)])
    def compose(*arguments):
        return subprocess.check_output([*command, *arguments], env=env, text=True, timeout=180)
    services = ["analyzer", "notifications", "receiver"] + ["worker"]
    compose("up", "--build", "-d", "--wait", *services)
    base = compose_port(compose, "analyzer", 8080)
    operator = basic(env.get("LOGWATCH_OPERATOR_USER", "operator"), env["LOGWATCH_OPERATOR_PASSWORD"])
    collector = "Bearer " + env["LOGWATCH_COLLECTOR_TOKEN"]
    timestamp = datetime.now(timezone.utc).isoformat()
    run = "webhook-" + uuid4().hex
    for index in range(2):
        event = {"event_id": run + str(index), "timestamp": timestamp, "service": run, "message": "Database connection failed"}
        status, _, _ = exchange(base + "/api/ingest", [event, event], collector)
        if status not in (200, 202):
            raise RuntimeError(f"Ingestion returned HTTP {status}")
    def received():
        code = "import urllib.request;print(urllib.request.urlopen('http://localhost:9000').read().decode())"
        rows = json.loads(compose("exec", "-T", "receiver", "python", "-c", code))
        return rows if len(rows) >= 2 else None
    rows = wait_for(received)
    if len(rows) != 2 or rows[0]["notification_id"] != rows[1]["notification_id"]:
        raise RuntimeError("The retry must preserve its notification identity")
    def acknowledged():
        status, _, metrics = exchange(base + "/api/metrics", auth=operator)
        return metrics if status == 200 and metrics["notifications"]["pending"] == 0 else None
    metrics = wait_for(acknowledged)
    result = {"receiver_failed_first_request": True, "attempts": len(rows), "same_notification_id": True,
              "duplicates_did_not_notify_again": True, "notifications": metrics["notifications"]}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
