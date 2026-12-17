"""Capture held-out Gitea request logs through Fluentd on a local Compose lab."""
import argparse
import json
import os
import secrets
import subprocess
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

from scripts.check_compose import basic, compose_port, exchange, wait_for


PROBES = (
    ("version", "/api/v1/version", "public", 200, "normal"),
    ("health", "/api/healthz", "public", 200, "normal"),
    ("settings", "/api/v1/settings/api", "public", 200, "normal"),
    ("repository_search", "/api/v1/repos/search", "public", 200, "normal"),
    ("expected_missing_repository", "/api/v1/repos/audit-missing/nonexistent", "public", 404, "normal"),
    ("expected_no_session", "/api/v1/user", "public", 401, "normal"),
    ("expected_no_admin_session", "/api/v1/admin/users", "public", 401, "normal"),
    ("authenticated_user", "/api/v1/user", "member", 200, "normal"),
    ("authenticated_repositories", "/api/v1/user/repos", "member", 200, "normal"),
    ("wrong_password", "/api/v1/user", "invalid", 401, "authentication_failure"),
    ("admin_users_denied", "/api/v1/admin/users", "member", 403, "access_denied"),
    ("admin_organizations_denied", "/api/v1/admin/orgs", "member", 403, "access_denied"),
)


def capture(project, overlay):
    command = ["docker", "compose", "-p", project, "-f", "compose.yaml", "-f", "experiments/gitea.compose.yaml"]
    if overlay:
        command.extend(["-f", overlay])

    def compose(*arguments):
        return subprocess.run([*command, *arguments], capture_output=True, text=True, timeout=30, check=True).stdout

    analyzer, gitea = compose_port(compose, "analyzer", 8080), compose_port(compose, "gitea", 3000)
    from scripts.client import settings
    values = settings()
    password = values.get("LOGWATCH_OPERATOR_PASSWORD")
    operator = basic(values.get("LOGWATCH_OPERATOR_USER", "operator"), password) if password else ""
    version = wait_for(lambda: response[2]["version"] if (response := exchange(gitea + "/api/v1/version"))[0] == 200 else None)
    container_id = compose("ps", "-q", "gitea").strip()
    image = subprocess.run(["docker", "inspect", "--format", "{{.Config.Image}}", container_id],
                           capture_output=True, text=True, timeout=10, check=True).stdout.strip()
    run = str(uuid4())
    username = "audit-" + run[:12]
    member_password = secrets.token_urlsafe(24)
    admin = ("exec", "-T", "--user", "git", "gitea", "gitea", "--config", "/data/gitea/conf/app.ini", "admin", "user")
    compose(*admin, "create", "--username", username, "--password", member_password,
            "--email", f"{username}@example.invalid", "--must-change-password=false")
    credentials = {"public": "", "member": basic(username, member_password), "invalid": basic(username, "local-test-invalid")}
    rows = []
    try:
        for action, path, session, expected_status, label in PROBES:
            marker = str(uuid4())
            actual, _, _ = exchange(gitea + path + "?logwatch_trace=" + marker, auth=credentials[session])
            if actual != expected_status:
                raise RuntimeError(f"{action} on {version}: expected {expected_status}, got {actual}")
            query = urlencode({"service": "gitea", "query": marker})

            def native_request():
                status, _, values = exchange(analyzer + "/api/events?" + query, auth=operator)
                if status != 200:
                    raise RuntimeError(f"Analyzer returned HTTP {status}")
                matches = [row for row in values if f"completed GET {path}?logwatch_trace={marker} " in row["message"]]
                if len(matches) > 1:
                    raise RuntimeError(f"Multiple native Gitea log lines for {action}")
                return matches[0] if matches else None

            row = wait_for(native_request)
            raw = json.loads(row["raw"])
            if f", {actual} " not in row["message"] or not container_id.startswith(raw["container_id"]):
                raise RuntimeError(f"The Gitea HTTP result and native log do not match for {action}")
            rows.append({"id": f"{run}:{action}", "action": action, "run_id": run, "label": label,
                         "expected_rejection": label == "normal" and actual >= 400,
                         "context_sufficiency": "credential_reason_missing" if actual == 401 else "request_outcome",
                         "http_status": actual, "path": path, "trace": marker, "service": "gitea", "raw": raw,
                         "message": row["message"], "label_basis": "correlated_http_result_and_controlled_session"})
    finally:
        compose(*admin, "delete", "--username", username)
    return {"run_id": run, "source": "gitea", "gitea_version": version, "image": image, "rows": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--overlay")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.project in ("", "logwatch"):
        parser.error("Use an isolated Compose project")
    corpus = capture(args.project, args.overlay)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(corpus, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"gitea_version": corpus["gitea_version"], "rows": len(corpus["rows"]), "output": str(args.output)}))


if __name__ == "__main__":
    main()
