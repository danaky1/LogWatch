"""Compare PostgreSQL workers on identical workloads in separate benchmark databases."""
import argparse
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median
from threading import Event, Lock
from time import perf_counter
from uuid import uuid4

from scripts.benchmark_storage import latency
from scripts.check_compose import basic, compose_port, exchange
from scripts.client import settings


BENCHMARK_PREFIXES = ("scale-work-", "scale-probe-")


class BenchStack:
    def __init__(self, project):
        labels = ["docker", "compose", "-p", project, "-f", "compose.yaml"]
        self.command = labels
        self.env = settings()
        self.url = compose_port(self.compose, "analyzer", 8080)
        password = self.env.get("LOGWATCH_OPERATOR_PASSWORD")
        self.reader = basic(self.env.get("LOGWATCH_OPERATOR_USER", "operator"), password) if password else ""
        token = self.env.get("LOGWATCH_COLLECTOR_TOKEN")
        self.collector = "Bearer " + token if token else ""

    def compose(self, *args, check=True):
        return subprocess.run([*self.command, *args], env=self.env, stdout=subprocess.PIPE, text=True,
                              check=check, timeout=100).stdout

    def request(self, path, body=None, expect=200, *, write=False):
        status, _, value = exchange(self.url + path, body, self.collector if write else self.reader)
        if status != expect:
            raise RuntimeError(f"{path}: HTTP {status} {value}")
        return value

    def use_database(self, database, workers):
        self.env["LOGWATCH_ANALYSIS_DATABASE"] = database
        self.compose("up", "-d", "--wait", "--wait-timeout", "65", "--scale", f"worker={workers}", "analyzer", "worker")
        replicas = self.compose("ps", "--status", "running", "-q", "worker").split()
        if len(replicas) != workers:
            raise RuntimeError(f"Expected {workers} workers, found {len(replicas)}")


def workload(batches, services):
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=3)
    data = []
    probes = []
    for batch in range(batches):
        records = []
        # A deterministic rotated service order interleaves work without changing the mix.
        for offset in range(4):
            service = f"scale-work-{(batch * 4 + offset) % services:02}"
            for index in range(16):
                step = (batch % 20) * 2 + (15 - index) / 100
                records.append({"event_id": f"{batch}-{offset}-{index}", "service": service,
                                "timestamp": (base + timedelta(seconds=step)).isoformat(), "source_ip": "192.0.2.3",
                                "message": "Authentication failed" if index % 4 == 0 else "Normal request"})
        if batch % max(1, batches // 16) == 0:
            name = f"scale-probe-{batch:04}"
            probes.append(name)
            records.append({"event_id": name, "service": name, "message": "Database connection failed",
                            "timestamp": (base + timedelta(seconds=30)).isoformat()})
        data.append(records)
    return data, probes


def measure(stack, data, probes, workers, services):
    target = set(probes)
    expected_events = sum(map(len, data))
    expected_evidence = len(data) * 16 + len(probes)
    started = perf_counter()
    sent = {}
    sent_lock = Lock()
    aborted = Event()

    def producer(records):
        begin = perf_counter()
        name = records[-1]["service"]
        if name in target:
            with sent_lock:
                sent[name] = begin
        response = stack.request("/api/ingest", records, 202, write=True)
        if response != {"queued": len(records), "rejected": 0}:
            raise RuntimeError(response)
        return perf_counter() - begin

    def observe():
        seen, backlog, reads = {}, [], []
        completed_at = None
        while perf_counter() - started < 150 and not aborted.is_set():
            before_read = perf_counter()
            incidents = stack.request("/api/incidents?page_size=200")["items"]
            now = perf_counter()
            reads.append(now - before_read)
            for card in incidents:
                if card["service"] in target:
                    seen.setdefault(card["service"], (now, card))
            metrics = stack.request("/api/metrics")
            queue = metrics["postgres_queue"]
            backlog.append(queue["pending_events"])
            if queue["failed_jobs"]:
                raise RuntimeError("The benchmark moved a job out of the active queue")
            accepted = sum(row["accepted"] for row in metrics["sources"] if row["service"].startswith(BENCHMARK_PREFIXES))
            if accepted >= expected_events and completed_at is None:
                completed_at = perf_counter()
            if completed_at is not None and seen.keys() == target:
                return seen, backlog, reads, completed_at
            aborted.wait(0.08)
        raise RuntimeError("The benchmark did not process and observe all events")

    with ThreadPoolExecutor(max_workers=5) as pool:
        collected = pool.submit(observe)
        try:
            admissions = list(pool.map(producer, data))
            seen, backlog, reads, completed_at = collected.result(timeout=150)
        finally:
            aborted.set()
    cards = stack.request("/api/incidents?page_size=200")["items"]
    metrics = stack.request("/api/metrics")
    bench_stats = [row for row in metrics["sources"] if row["service"].startswith(BENCHMARK_PREFIXES)]
    saved = sum(row["accepted"] for row in bench_stats)
    recognized = [row for row in cards if row["service"].startswith(BENCHMARK_PREFIXES)]
    evidence = sum(row["evidence_count"] for row in recognized)
    types = {row["service"]: (row["type"], row["source_ip"]) for row in recognized}
    expected_types = {f"scale-work-{i:02}": ("brute_force", "192.0.2.3") for i in range(services)}
    expected_types.update({name: ("database_unavailable", "dependency") for name in target})
    if (saved != expected_events or len(recognized) != len(expected_types) or types != expected_types
            or evidence != expected_evidence):
        raise RuntimeError(f"Correlation differs: {saved=}, cards={len(recognized)}, {evidence=}, {types=}")
    duration = completed_at - started
    return {"workers": workers, "processed_events": saved, "matched_incidents": len(recognized),
            "evidence_links": evidence, "peak_pending_events": max(backlog),
            "seconds_to_drain": round(duration, 3), "events_per_second": round(saved / duration, 1),
            "admission": latency(admissions), "read_incidents": latency(reads),
            "until_card": latency([seen[service][0] - sent[service] for service in sorted(seen)])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, help="Name of an already running isolated PostgreSQL Compose project")
    parser.add_argument("--batches", type=int, default=96)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--output", type=Path, default=Path("data/qa/postgres-scale-1208.json"))
    args = parser.parse_args()
    if args.project in ("", "logwatch") or not 16 <= args.batches <= 200 or not 1 <= args.rounds <= 5:
        parser.error("Use an isolated project, 16..200 batches and 1..5 rounds")
    stack = BenchStack(args.project)
    original_database = stack.env.get("LOGWATCH_ANALYSIS_DATABASE", "logwatch")
    original_workers = len(stack.compose("ps", "--status", "running", "-q", "worker").split())
    if not original_workers or "postgres_queue" not in stack.request("/api/metrics"):
        raise RuntimeError("Start the Scale Compose project before running the benchmark")
    results = []
    workloads = (("independent_services", 32), ("single_service", 1))
    try:
        for mode, services in workloads:
            for turn in range(args.rounds):
                for workers in ((1, 2, 4) if not turn % 2 else (4, 2, 1)):
                    database = "benchmark_" + uuid4().hex[:16]
                    stack.compose("exec", "-T", "storage", "createdb", "-U", "logwatch", database)
                    stack.use_database(database, workers)
                    data, probes = workload(args.batches, services)
                    result = {"workload": mode, "round": turn + 1, **measure(stack, data, probes, workers, services)}
                    results.append(result)
                    print(json.dumps(result), flush=True)
    finally:
        stack.use_database(original_database, original_workers)
    summary = {}
    for mode, _ in workloads:
        summary[mode] = {}
        for count in (1, 2, 4):
            group = [run for run in results if run["workload"] == mode and run["workers"] == count]
            summary[mode][count] = {"median_events_per_second": round(median(run["events_per_second"] for run in group), 1),
                                    "median_p95_card_ms": round(median(run["until_card"]["p95_ms"] for run in group), 1)}
    report = {"batches": args.batches, "parallel_producers": 4, "rounds": args.rounds, "summary": summary, "runs": results}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
