"""Back up, restore and retain the Compose PostgreSQL store using its own client tools."""
import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from time import sleep


VERIFY_SQL = """SELECT json_build_object(
 'events',(SELECT COUNT(*) FROM events), 'incidents',(SELECT COUNT(*) FROM incidents),
 'evidence',(SELECT COUNT(*) FROM evidence), 'reviews',(SELECT COUNT(*) FROM incident_reviews),
 'pending_jobs',(SELECT COUNT(*) FROM ingest_jobs),
 'notifications',(SELECT COUNT(*) FROM notification_outbox),
 'classifier',(SELECT value FROM settings WHERE key='classifier'),
 'invalid_evidence_counts',(SELECT COUNT(*) FROM incidents i WHERE evidence_count <>
     (SELECT COUNT(*) FROM evidence e WHERE e.incident_id=i.id))
);"""


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def identifier(value):
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", value):
        raise argparse.ArgumentTypeError("Use a lowercase PostgreSQL identifier, at most 63 characters")
    return value


def digest(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


class Tools:
    def __init__(self, project, overlays):
        self.command = ["docker", "compose", "-p", project, "-f", "compose.yaml"]
        for overlay in overlays:
            self.command.extend(["-f", overlay])

    def run(self, *args, source=None, output=subprocess.PIPE):
        return subprocess.run([*self.command, "exec", "-T", "storage", *args], stdin=source, stdout=output,
                              check=True, timeout=600).stdout

    def verify(self, database):
        result = json.loads(self.run("psql", "-U", "logwatch", "-d", database, "-At", "-v", "ON_ERROR_STOP=1", "-c", VERIFY_SQL))
        if result["invalid_evidence_counts"]:
            raise ValueError("Incident evidence count is inconsistent")
        return result

    def backup(self, database, destination):
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        # Exclusive output creation prevents overwriting a previous recovery point.
        with destination.open("xb") as output:
            try:
                self.run("pg_dump", "-U", "logwatch", "-d", database, "-Fc", "--no-owner", output=output)
            except BaseException:
                output.close()
                destination.unlink()
                raise
        try:
            with destination.open("rb") as source:
                self.run("pg_restore", "--list", source=source)
            checksum = digest(destination)
            with destination.with_suffix(destination.suffix + ".sha256").open("x", encoding="ascii") as output:
                output.write(checksum + "\n")
        except BaseException:
            destination.unlink()
            raise
        return {"backup": str(destination), "sha256": checksum, "bytes": destination.stat().st_size}

    def restore(self, archive, database):
        archive = Path(archive)
        expected = archive.with_suffix(archive.suffix + ".sha256").read_text(encoding="ascii").strip()
        if digest(archive) != expected:
            raise ValueError("Archive checksum does not match")
        # createdb fails if the name exists. Never restore over any existing database.
        self.run("createdb", "-U", "logwatch", database)
        with archive.open("rb") as source:
            self.run("pg_restore", "-U", "logwatch", "-d", database, "--no-owner", "--no-acl", "--exit-on-error", source=source)
        return self.verify(database)

    def prune(self, database, event_days, incident_days, quarantine_days, apply=False):
        from logwatch.retention import retention_sql
        sql = "BEGIN;" + retention_sql(event_days, incident_days, quarantine_days) + ("COMMIT;" if apply else "ROLLBACK;")
        return json.loads(self.run("psql", "-U", "logwatch", "-d", database, "-qAt", "-v", "ON_ERROR_STOP=1", "-c", sql))


def rotate(directory, keep):
    files = sorted(Path(directory).glob("logwatch-pg-????????T????????????Z.dump"), reverse=True)
    for path in files[keep:]:
        checksum = path.with_suffix(".dump.sha256")
        if path.is_file() and not path.is_symlink() and checksum.is_file() and not checksum.is_symlink():
            path.unlink()
            checksum.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", default="logwatch")
    parser.add_argument("--extra-compose", action="append", default=[])
    parser.add_argument("--database", type=identifier, default="logwatch")
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("verify")
    backup = sub.add_parser("backup")
    backup.add_argument("destination", type=Path)
    restore = sub.add_parser("restore")
    restore.add_argument("archive", type=Path)
    restore.add_argument("--into", type=identifier, required=True)
    prune = sub.add_parser("prune")
    for name, default in (("event", 30), ("incident", 180), ("quarantine", 30)):
        prune.add_argument(f"--{name}-days", type=positive, default=default)
    prune.add_argument("--apply", action="store_true")
    schedule = sub.add_parser("schedule")
    schedule.add_argument("directory", type=Path)
    schedule.add_argument("--every-hours", type=positive, default=24)
    schedule.add_argument("--keep", type=positive, default=7)
    args = parser.parse_args()
    tools = Tools(args.project, args.extra_compose)
    if args.action == "backup":
        result = tools.backup(args.database, args.destination)
    elif args.action == "restore":
        result = tools.restore(args.archive, args.into)
    elif args.action == "prune":
        result = tools.prune(args.database, args.event_days, args.incident_days, args.quarantine_days, args.apply)
    elif args.action == "schedule":
        while True:
            filename = datetime.now(timezone.utc).strftime("logwatch-pg-%Y%m%dT%H%M%S%fZ.dump")
            print(json.dumps(tools.backup(args.database, args.directory / filename)), flush=True)
            rotate(args.directory, args.keep)
            sleep(args.every_hours * 3600)
    else:
        result = tools.verify(args.database)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
