"""Measure reference ingestion and sustained HTTP writes with concurrent reads."""
import argparse
import json
import math
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median
from time import perf_counter
from urllib.request import Request, urlopen

from logwatch.access import Access
from logwatch.sandbox import SandboxStore as Store
from logwatch.postgres import inventory
from logwatch.sandbox import make_test_server as make_server


def latency(samples):
    ordered = sorted(samples)
    return {"samples": len(samples), "p50_ms": round(median(ordered) * 1000, 3),
            "p95_ms": round(ordered[math.ceil(0.95 * len(ordered)) - 1] * 1000, 3)}


def size(store):
    return store.db.execute("""SELECT COALESCE(SUM(pg_total_relation_size(c.oid)),0)::bigint AS n
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=current_schema() AND c.relkind='r'""").fetchone()["n"]


def reference():
    timings = {}
    for mode, message in (("normal", "Normal log"), ("dense_single_source", "Authentication failed")):
        samples = []
        for _ in range(3):
            store = Store()
            try:
                now = datetime.now(timezone.utc)
                records = [{"event_id": str(i), "service": "audit", "source_ip": "192.0.2.1", "message": message,
                            "timestamp": (now + timedelta(milliseconds=i * 4)).isoformat()} for i in range(1000)]
                start = perf_counter()
                for index in range(0, 1000, 100):
                    if store.ingest(records[index:index+100])["accepted"] != 100:
                        raise RuntimeError("Reference records were lost")
                samples.append(perf_counter() - start)
                if mode == "dense_single_source" and store.incidents()[0]["evidence_count"] != 1000:
                    raise RuntimeError("Dense reference evidence is incomplete")
            finally:
                store.close()
        timings[mode] = [round(sample, 6) for sample in samples]
    return timings


def sustained(duration, batch, interval):
    server = make_server(port=0, access=Access())
    # Keep request logs out of the timings and report.
    server.RequestHandlerClass.log_message = lambda *args: None
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    done = threading.Event()
    base = f"http://127.0.0.1:{server.server_port}"

    def request(endpoint, rows=None):
        body = json.dumps(rows).encode() if rows is not None else None
        url = Request(base + endpoint, body, {"Content-Type": "application/json"})
        with urlopen(url, timeout=10) as response:
            return json.load(response)

    def read():
        samples = []
        while not done.is_set():
            started = perf_counter()
            request("/api/events?page_size=25&summary=1")
            request("/api/incidents?page_size=25")
            samples.append(perf_counter() - started)
            done.wait(0.025)
        return samples

    writes, sizes = [], []
    sent = 0
    start = perf_counter()
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            readers = [pool.submit(read) for _ in range(2)]
            try:
                while perf_counter() - start < duration:
                    rows = [{"event_id": str(index), "service": f"bench-{(index // 4) % 8}", "source_ip": "192.0.2.3",
                             "message": "Authentication failed" if index % 4 == 0 else "Normal request"}
                            for index in range(sent, sent + batch)]
                    tick = perf_counter()
                    result = request("/api/events", rows)
                    if result != {"accepted": batch, "duplicates": 0}:
                        raise RuntimeError(result)
                    writes.append(perf_counter() - tick)
                    sent += batch
                    sizes.append(size(server.store))
                    done.wait(max(0, interval - (perf_counter() - tick)))
            finally:
                done.set()
            reads = [sample for future in readers for sample in future.result()]
        counts = inventory(server.store)
        if counts["events"] != sent or counts["evidence"] != sent // 4:
            raise RuntimeError(f"Incomplete benchmark data: {counts}")
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
        server.store.close()
    return {"duration_seconds": duration, "batch_size": batch, "batch_interval_seconds": interval, "readers": 2,
            "events": sent, "events_per_second": round(sent / duration, 1),
            "arrival_batch_http": latency(writes), "two_read_requests_http": latency(reads),
            "peak_relation_bytes": max(sizes), "storage": "postgresql", "counts": counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--output", type=Path, default=Path("data/qa/postgres-storage.json"))
    args = parser.parse_args()
    if args.duration < 1:
        parser.error("--duration must be at least one second")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        report = {"reference_1000_seconds": reference(), "mixed_postgres_http": sustained(
            args.duration, batch=40, interval=0.2)}
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
