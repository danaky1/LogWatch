"""Generate a SYNTHETIC development corpus; not independent real-world evidence."""
import argparse
import json
import random
from pathlib import Path

from logwatch.classification import clean_text

# Entire wording families stay in one split, including all numeric variants.
# No labels or family identifiers enter model features.
FAMILIES = {
    "normal": [
        "Request completed successfully status 200 duration {n} ms",
        "User signed in successfully session {n}",
        "Database query completed successfully rows {n}",
        "Health check passed worker {n} ready",
        "Successful response delivered to client request {n}",
        "Database connection established pool size {n}",
        "User authentication successful login session {n}",
        "Access granted to public resource request {n}",
    ],
    "authentication_failure": [
        "Authentication failed for user account{n} from {ip}",
        "Login rejected invalid password attempt {n} source {ip}",
        "Invalid credentials supplied for account {n} remote {ip}",
        "Password verification failed for user {n} client {ip}",
        "User authentication failed attempt {n} remote address {ip}",
        "Sign in rejected incorrect credentials account {n} ip {ip}",
        "Login failed password mismatch account {n} remote {ip}",
        "Authentication rejected invalid user credentials {n} client {ip}",
    ],
    "access_denied": [
        "Access denied to protected resource request {n} from {ip}",
        "Forbidden request HTTP 403 path private item {n} client {ip}",
        "Permission denied insufficient privileges user {n} remote {ip}",
        "Authorization rejected restricted endpoint item {n} address {ip}",
        "Access denied by authorization policy request {n} ip {ip}",
        "Forbidden resource insufficient permission account {n} client {ip}",
        "HTTP 403 denied access to admin resource request {n} source {ip}",
        "User has no permission to access protected endpoint {n} remote {ip}",
    ],
    "dependency_unavailable": [
        "Database connection failed host db port 5432 attempt {n}",
        "Unable to connect to database server connection refused retry {n}",
        "Database server unavailable connection timeout attempt {n}",
        "SQL database connection lost backend unreachable retry {n}",
        "Database connection failed pool initialization retry {n}",
        "Could not establish database connection server unavailable attempt {n}",
        "Database connect error connection refused by backend retry {n}",
        "Database connection timed out server not reachable attempt {n}",
    ],
}


def build_dataset(seed=42, variants=20):
    randomizer = random.Random(seed)
    records = []
    for label, templates in FAMILIES.items():
        for family, template in enumerate(templates):
            split = "train" if family < 4 else "validation" if family < 6 else "test"
            for variant in range(variants):
                n = randomizer.randrange(1, 99999)
                ip = f"192.0.2.{randomizer.randrange(1, 255)}"
                records.append({"id": f"synthetic-{label}-{family}-{variant}", "label": label,
                                "message": template.format(n=n, ip=ip), "split": split,
                                "group": f"{label}-family-{family}", "run_id": f"synthetic-run-{label}-{family}",
                                "provenance": "synthetic-handwritten-v1"})
    validate(records)
    return records


def validate(records):
    from logwatch.classification import CLASSES
    groups, texts, ids = {}, {}, set()
    for record in records:
        if record["id"] in ids:
            raise ValueError("Duplicate example ID")
        ids.add(record["id"])
        if record["label"] not in CLASSES or record["split"] not in ("train", "validation", "test"):
            raise ValueError("Invalid label/split")
        if not isinstance(record["message"], str) or not record["message"].strip():
            raise ValueError("Empty/non-text message")
        for mapping, key in ((groups, record["group"]), (groups, "run:" + record["run_id"]), (texts, clean_text(record["message"]))):
            if key in mapping and mapping[key] != record["split"]:
                raise ValueError("Data leakage: group, run or canonical message overlaps splits")
            mapping[key] = record["split"]
    for split in ("train", "validation", "test"):
        if {r["label"] for r in records if r["split"] == split} != set(CLASSES):
            raise ValueError("Every split must contain every class")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="data/ml/corpus.jsonl")
    args = parser.parse_args()
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = build_dataset()
    path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    print(json.dumps({"examples": len(rows), "output": str(path), "provenance": "SYNTHETIC ONLY"}))
