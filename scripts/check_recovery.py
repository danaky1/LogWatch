"""Test this project's Docker collector buffering; keeps all existing data."""
import json
import subprocess
import time
from urllib.request import urlopen

from scripts.scenario import run
from scripts.client import analyzer_request


def docker(*args):
    subprocess.run(["docker", "compose", *args], check=True)


def events():
    with urlopen(analyzer_request('/api/events'), timeout=3) as response:
        return json.load(response)


def main():
    before = {row["event_id"] for row in events()}
    try:
        docker("stop", "analyzer")
        run("http://127.0.0.1:8000", "brute-force")
        # Allow the flush to fail so the test exercises a persisted retry chunk.
        time.sleep(3)
        docker("restart", "collector")
    finally:
        docker("start", "analyzer", "collector")
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            after = events()
            received = [row for row in after if row["event_id"] not in before]
            if len(received) >= 7:
                assert len(received) == 7, received
                assert all(row["category"] == "authentication_failure" for row in received)
                print(json.dumps({"recovery": "PASS", "delivered_after_outage_and_collector_restart": len(received)}))
                return
        except OSError:
            pass
        time.sleep(0.5)
    raise RuntimeError("Buffered events did not arrive within 45 seconds")


if __name__ == "__main__":
    main()
