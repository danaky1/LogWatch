"""Read local analyzer credentials without changing the importing process environment."""
import base64
import os
from pathlib import Path
from urllib.request import Request

from scripts.check_install import read_env


def settings():
    return read_env(Path(os.getenv("LOGWATCH_ENV_FILE", ".env")))


def operator_headers():
    values = settings()
    secret_file = values.get("LOGWATCH_OPERATOR_PASSWORD_FILE")
    password = Path(secret_file).read_text(encoding="utf-8").rstrip("\r\n") if secret_file else values.get("LOGWATCH_OPERATOR_PASSWORD", "")
    if not password:
        return {}
    value = base64.b64encode((values.get("LOGWATCH_OPERATOR_USER", "operator") + ":" + password).encode()).decode()
    return {"Authorization": "Basic " + value}


def analyzer_request(path, base=None):
    values = settings()
    base = base or values.get("LOGWATCH_URL", "http://127.0.0.1:" + values.get("LOGWATCH_PORT", "8080"))
    return Request(base.rstrip("/") + path, headers=operator_headers())
