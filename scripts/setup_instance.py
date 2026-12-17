"""Create local credentials once. Existing .env files are never overwritten."""
import argparse
import os
import secrets
from pathlib import Path


def create(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ".env"
    # Exclusive creation prevents accidental credential rotation on an existing instance.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
        output.write("# Local credentials. Do not commit or share this file.\n"
                     "LOGWATCH_REQUIRE_AUTH=1\nLOGWATCH_VIEWER_USER=viewer\n"
                     f"LOGWATCH_VIEWER_PASSWORD={secrets.token_urlsafe(24)}\n"
                     "LOGWATCH_OPERATOR_USER=operator\n"
                     f"LOGWATCH_OPERATOR_PASSWORD={secrets.token_urlsafe(24)}\n"
                     f"LOGWATCH_COLLECTOR_TOKEN={secrets.token_urlsafe(32)}\n"
                     f"LOGWATCH_STORAGE_PASSWORD={secrets.token_urlsafe(32)}\n"
                     "LOGWATCH_EXPECTED_SOURCES=\n")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path("."))
    args = parser.parse_args()
    try:
        path = create(args.directory)
    except FileExistsError:
        path = args.directory / ".env"
        lines = path.read_text(encoding="utf-8").splitlines()
        keys = {line.split("=", 1)[0].strip() for line in lines if "=" in line and not line.startswith("#")}
        if "LOGWATCH_STORAGE_PASSWORD" not in keys:
            with path.open("a", encoding="utf-8") as output:
                output.write(f"\nLOGWATCH_STORAGE_PASSWORD={secrets.token_urlsafe(32)}\n")
            parser.exit(0, "Added PostgreSQL storage password. Existing credentials preserved.\n")
        parser.exit(0, "Existing .env preserved. Configure empty values there if needed.\n")
    print(f"Created {path}. Read credentials locally; then run docker compose up --build -d.")


if __name__ == "__main__":
    main()
