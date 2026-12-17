"""Small isolated smoke benchmark, not a production capacity claim."""
import json
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from logwatch.sandbox import SandboxStore as Store
from logwatch.postgres import inventory


def main():
    with tempfile.TemporaryDirectory() as directory:
        store = Store()
        try:
            now = datetime.now(timezone.utc).isoformat()
            batches = [[{"event_id": f"normal-{b}-{i}", "message": "Normal request", "timestamp": now}
                        for i in range(100)] for b in range(20)]
            start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=8) as executor:
                results = list(executor.map(store.ingest, batches))
            normal_seconds = time.perf_counter() - start
            assert sum(r["accepted"] for r in results) == 2000
            records = [{"event_id": f"attack-{i}", "message": "Authentication failed", "service": "load",
                        "source_ip": "192.0.2.1", "timestamp": now} for i in range(500)]
            start = time.perf_counter()
            store.ingest(records)
            attack_seconds = time.perf_counter() - start
            assert len(store.incidents()) == 1
            assert store.incidents()[0]["evidence_count"] == 500
            assert inventory(store)["events"] == 2500
            print(json.dumps({"load": "PASS", "normal_events": 2000, "parallel_workers": 8,
                              "normal_seconds": round(normal_seconds, 3), "attack_events": 500,
                              "attack_seconds": round(attack_seconds, 3), "storage": "postgresql"}))
        finally:
            store.close()


if __name__ == "__main__":
    main()
