"""Drain the PostgreSQL ingestion queue in a separate process."""
import argparse
import os
import signal
from threading import Event

from logwatch.postgres import PostgresStore, psycopg
from logwatch.server import classifier_from_environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retry-job", type=int)
    args = parser.parse_args()
    dsn = os.environ["LOGWATCH_POSTGRES_DSN"]
    classifier = classifier_from_environment()
    if args.retry_job is not None:
        with PostgresStore(dsn, classifier) as store:
            if not store.ready() or not store.retry_failed_job(args.retry_job):
                parser.error("No failed job matched this identifier and classifier")
        print(f"LogWatch worker: job {args.retry_job} returned to the queue", flush=True)
        return
    stopped = Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    while not stopped.is_set():
        try:
            with PostgresStore(dsn, classifier) as store:
                if not store.ready():
                    raise ValueError("Worker classifier differs from the PostgreSQL store")
                while not stopped.is_set():
                    if not store.process_job():
                        stopped.wait(0.10)
        except psycopg.OperationalError as exc:
            print(f"LogWatch worker: storage unavailable ({type(exc).__name__})", flush=True)
            stopped.wait(1)


if __name__ == "__main__":
    main()
