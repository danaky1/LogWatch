"""Authentication for loopback deployments with optional distinct roles."""
import base64
import hashlib
import hmac
import os
from pathlib import Path


def _secret(name):
    file = os.getenv(name + "_FILE")
    return Path(file).read_text(encoding="utf-8").rstrip("\r\n") if file else os.getenv(name, "")


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).digest()


class Access:
    def __init__(self, viewer=("", ""), operator=("", ""), collector=""):
        self.accounts = [(role, user, _digest(user + ":" + password))
                         for role, (user, password) in (("viewer", viewer), ("operator", operator)) if password]
        if any(not user or ":" in user or not user.isascii() for _, user, _ in self.accounts):
            raise ValueError("Access usernames must be ASCII and cannot contain a colon")
        if len({user for _, user, _ in self.accounts}) != len(self.accounts):
            raise ValueError("Observer and operator must have distinct usernames")
        self.collector = _digest(collector) if collector else None
        self.enabled = bool(self.accounts or self.collector)

    @classmethod
    def from_environment(cls):
        access = cls(viewer=(os.getenv("LOGWATCH_VIEWER_USER", "viewer"), _secret("LOGWATCH_VIEWER_PASSWORD")),
                   operator=(os.getenv("LOGWATCH_OPERATOR_USER", "operator"), _secret("LOGWATCH_OPERATOR_PASSWORD")),
                   collector=_secret("LOGWATCH_COLLECTOR_TOKEN"))
        if os.getenv("LOGWATCH_REQUIRE_AUTH", "0") == "1" and (
                {role for role, _, _ in access.accounts} != {"operator", "viewer"} or not access.collector):
            raise ValueError("Configure viewer/operator passwords and a collector token, or use explicit local demo mode")
        return access

    def identify(self, authorization):
        if not self.enabled:
            return "local", "operator"
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "basic":
            try:
                provided = _digest(base64.b64decode(value, validate=True).decode("utf-8"))
            except (ValueError, UnicodeError):
                return None, None
            found = None, None
            for role, user, digest in self.accounts:
                if hmac.compare_digest(provided, digest):
                    found = user, role
            return found
        if scheme.lower() == "bearer" and self.collector and hmac.compare_digest(_digest(value), self.collector):
            return "collector", "collector"
        return None, None
